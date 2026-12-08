package nosqlinject

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/state"
	"github.com/dukotah/tyto/internal/tool"
)

// Every server below is an httptest server written from scratch for this file,
// not the proving-ground lab. That is deliberate twice over: the lab's port may
// be held by another process, and more importantly a detector that only works
// against the lab it was written beside has proved nothing. The field names,
// paths and response shapes here are unrelated to lab-nosql.py.

// ----------------------------------------------------------------- a tiny store
// mongoish is a few lines of the query language, enough to make a server behave
// like an injectable one. The tests assert against the ADAPTER, so the store
// only has to be honest about what an operator object does.
func mongoish(doc map[string]string, flt map[string]any) bool {
	for k, v := range flt {
		got, ok := doc[k]
		if !ok {
			return false
		}
		switch cond := v.(type) {
		case string:
			if got != cond {
				return false
			}
		case map[string]any:
			matched := false
			for op, arg := range cond {
				switch op {
				case "$ne":
					matched = fmt.Sprint(arg) != got
				case "$gt":
					matched = got > fmt.Sprint(arg)
				case "$regex":
					re, err := regexp.Compile(fmt.Sprint(arg))
					matched = err == nil && re.MatchString(got)
				case "$in":
					matched = false
					if l, ok := arg.([]any); ok {
						for _, e := range l {
							if fmt.Sprint(e) == got {
								matched = true
							}
						}
					}
				default:
					matched = false
				}
				if !matched {
					return false
				}
			}
		default:
			return false
		}
	}
	return true
}

// bracketQS is the naive parser frameworks ship: name[sub]=v -> nested object.
var bracketRe = regexp.MustCompile(`^([^\[\]]+)\[([^\[\]]+)\]$`)

func bracketQS(r *http.Request) map[string]any {
	out := map[string]any{}
	for k, vs := range r.URL.Query() {
		if len(vs) == 0 {
			continue
		}
		if m := bracketRe.FindStringSubmatch(k); m != nil {
			sub, _ := out[m[1]].(map[string]any)
			if sub == nil {
				sub = map[string]any{}
			}
			sub[m[2]] = vs[0]
			out[m[1]] = sub
		} else {
			out[k] = vs[0]
		}
	}
	return out
}

func readJSON(r *http.Request) map[string]any {
	b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
	out := map[string]any{}
	_ = json.Unmarshal(b, &out)
	return out
}

func runFilter(t *testing.T, target string, params map[string]string) action.Result {
	t.Helper()
	res, err := NewFilter().Execute(context.Background(), action.Action{
		ID: "f1", Target: target, Params: params,
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	return res
}

func run(t *testing.T, target string, params map[string]string) action.Result {
	t.Helper()
	res, err := New().Execute(context.Background(), action.Action{
		ID: "a1", Target: target, Params: params,
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	return res
}

// ------------------------------------------------- the injectable JSON login
// A login that drops the request body straight into its filter. One credential
// field injected alone cannot bypass it, because the OTHER condition still has
// to be satisfied — which is exactly why the adapter needs an all-fields pass.
func injectableLogin(t *testing.T) *httptest.Server {
	t.Helper()
	records := []map[string]string{{"user_handle": "rosalind.t", "pass_phrase": "correct horse"}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
			w.WriteHeader(http.StatusUnsupportedMediaType)
			return
		}
		flt := readJSON(r)
		for _, d := range records {
			if mongoish(d, flt) {
				w.Header().Set("Set-Cookie", "sid=abc123; Path=/")
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"ok":true,"who":"` + d["user_handle"] + `"}`))
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"ok":false,"error":"nope"}`))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestJSONLoginOperatorInjectionIsFoundAsAnAuthBypass(t *testing.T) {
	srv := injectableLogin(t)
	res := run(t, srv.URL, map[string]string{
		"mode": modeJSON, "fields": "user_handle,pass_phrase",
	})
	if len(res.Findings) == 0 {
		t.Fatalf("the login drops the body into its filter and must be reported; output=%q", res.Output)
	}
	f := res.Findings[0]
	if f.Severity != state.SeverityCritical {
		t.Errorf("a probe that turned a 401 into a 200 with a session cookie is a bypass, "+
			"so severity must be critical; got %v (%s)", f.Severity, f.Title)
	}
	if !strings.Contains(strings.ToLower(f.Title), "bypass") {
		t.Errorf("the title should name the consequence, got %q", f.Title)
	}
	if !f.Validated {
		t.Error("the adapter directly observed the differential, so it claims validation and " +
			"lets the state-side evidence contract decide")
	}
	// The evidence must carry all three legs. A reader cannot check "I saw a
	// differential"; they can check three quoted exchanges.
	for _, want := range []string{"baseline", "control", "probe"} {
		if !strings.Contains(strings.ToLower(f.Evidence), want) {
			t.Errorf("evidence does not show the %s leg:\n%s", want, f.Evidence)
		}
	}
	if f.Repro == "" || !strings.Contains(f.Repro, srv.URL) {
		t.Errorf("repro should be a re-sendable request, got %q", f.Repro)
	}
	if f.Param == "" {
		t.Error("the finding must name the input it is about, or two injectable params " +
			"collapse into one finding")
	}
}

// Injecting one credential field at a time cannot bypass an ANDed check. This
// pins the reason phase 2 exists: without it the class is invisible, and the
// test would pass for the wrong reason if the adapter ever "found" it per-field.
func TestPerFieldInjectionAloneCannotBypassAnANDedLogin(t *testing.T) {
	srv := injectableLogin(t)
	cl := &client{http: New().http, budget: 100}
	s := newSite(modeJSON, srv.URL, []string{"user_handle", "pass_phrase"}, nil, "test")

	base, err := cl.do(context.Background(), s, probeSpec{})
	if err != nil {
		t.Fatal(err)
	}
	one, err := cl.do(context.Background(), s,
		probeSpec{field: "pass_phrase", raw: `{"$ne":"zzz"}`})
	if err != nil {
		t.Fatal(err)
	}
	if one.code != base.code {
		t.Fatalf("the single-field probe changed the response (%d -> %d), so this server is not "+
			"the ANDed shape this test is about and the phase-2 rationale is untested",
			base.code, one.code)
	}
	all, err := cl.do(context.Background(), s, probeSpec{all: true, raw: `{"$ne":"zzz"}`})
	if err != nil {
		t.Fatal(err)
	}
	if all.code == base.code {
		t.Fatalf("the all-fields probe must bypass this login; got %d", all.code)
	}
}

// ------------------------------------------------- the injectable query string
func injectableSearch(t *testing.T) *httptest.Server {
	t.Helper()
	rows := []map[string]string{{"label": "copper kettle"}, {"label": "brass ferrule"}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		flt := bracketQS(r)
		if len(flt) == 0 {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"rows":[]}`))
			return
		}
		var hits []string
		for _, d := range rows {
			if mongoish(d, flt) {
				hits = append(hits, d["label"])
			}
		}
		w.Header().Set("Content-Type", "application/json")
		b, _ := json.Marshal(map[string]any{"rows": hits})
		_, _ = w.Write(b)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestQueryStringBracketOperatorInjectionIsFound(t *testing.T) {
	srv := injectableSearch(t)
	res := run(t, srv.URL+"/?label=copper%20kettle", nil)
	if len(res.Findings) == 0 {
		t.Fatalf("label[$ne]=x selects rows the caller did not name and must be reported; output=%q",
			res.Output)
	}
	f := res.Findings[0]
	if f.Param != "label" {
		t.Errorf("finding should be attributed to the injectable parameter, got %q", f.Param)
	}
	if !strings.Contains(f.Evidence, "[$") && !strings.Contains(f.Evidence, "%5B%24") {
		t.Errorf("evidence should show the bracketed operator that was sent:\n%s", f.Evidence)
	}
}

// --------------------------------------------------------------- THE DECOYS
// A login written correctly: types validated, $-keys refused, and ONE identical
// refusal for every rejection. The last clause is the one that matters — a
// distinguishable "bad type" error is itself a differential.
func TestStrictlyTypedLoginIsNotClaimed(t *testing.T) {
	refusal := `{"ok":false,"error":"nope"}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		flt := readJSON(r)
		w.Header().Set("Content-Type", "application/json")
		for k, v := range flt {
			if strings.HasPrefix(k, "$") {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(refusal))
				return
			}
			if _, ok := v.(string); !ok {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(refusal))
				return
			}
			_ = k
		}
		if flt["user_handle"] == "rosalind.t" && flt["pass_phrase"] == "correct horse" {
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(refusal))
	}))
	defer srv.Close()

	res := run(t, srv.URL, map[string]string{"mode": modeJSON, "fields": "user_handle,pass_phrase"})
	if len(res.Findings) != 0 {
		t.Fatalf("a login that validates types and refuses $-keys with ONE identical refusal has "+
			"no differential; claiming it is the false positive this control exists to prevent: %+v",
			res.Findings)
	}
}

// THE TRAP. This endpoint does NOT parse bracket syntax, so q[$ne]=x means q is
// simply absent — and the response changes, because the echoed term goes empty.
// "The response changed under a bracketed key" reports this one. The adapter's
// control is the same bracket coercion under a non-operator key, which produces
// the identical response, so the change is attributed to the missing parameter.
func TestBracketInsensitiveEndpointIsNotClaimed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		term := r.URL.Query().Get("q")
		w.Header().Set("Content-Type", "application/json")
		b, _ := json.Marshal(map[string]any{"term": term, "rows": []string{}})
		_, _ = w.Write(b)
	}))
	defer srv.Close()

	res := run(t, srv.URL+"/?q=kettle", nil)
	if len(res.Findings) != 0 {
		t.Fatalf("the response changes only because the parameter went missing under bracket "+
			"coercion; nothing was interpreted, so this must not be claimed: %+v", res.Findings)
	}
	if !strings.Contains(res.Output, "NON-operator shape") {
		t.Errorf("the reason the field was abandoned should be reported, not swallowed: %q", res.Output)
	}
}

// An endpoint that echoes its input differs between baseline and probe purely
// because the echo differs. Scrubbing the sent values is what excludes it.
func TestEchoOnlyEndpointIsNotClaimed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = fmt.Fprintf(w, "you searched for %s and we found nothing\n", r.URL.Query().Get("q"))
	}))
	defer srv.Close()

	res := run(t, srv.URL+"/?q=kettle", nil)
	if len(res.Findings) != 0 {
		t.Fatalf("an echo is not an interpretation: %+v", res.Findings)
	}
}

// A body carrying a nonce makes every comparison unequal. The field must be
// abandoned rather than reported — a deliberate false negative.
func TestNonDeterministicEndpointIsAbandonedNotClaimed(t *testing.T) {
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"request_id":%d,"rows":[]}`, n)
	}))
	defer srv.Close()

	res := run(t, srv.URL+"/?q=kettle", nil)
	if len(res.Findings) != 0 {
		t.Fatalf("a changing request id is not an injection: %+v", res.Findings)
	}
	if !strings.Contains(res.Output, "not deterministic") {
		t.Errorf("the abandonment reason should be reported: %q", res.Output)
	}
}

// --------------------------------------------------- filter-level operators
// An endpoint that merges unknown top-level keys into its filter. The probe must
// ISOLATE the operator: sent alongside a non-matching value it would be ANDed
// into a guaranteed non-match and the class would be invisible.
//
// This is nosqlfilter, not nosqlinject: isolating the operator means asking the
// database to evaluate a caller-written predicate over a whole collection, so it
// is CategoryExploit/RiskHigh behind an unconditional approval gate.
func TestFilterLevelWhereIsFoundOnlyWhenIsolated(t *testing.T) {
	rows := []map[string]string{{"label": "copper kettle"}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		w.Header().Set("Content-Type", "application/json")
		// Every condition is ANDed, including a $where that this toy honours.
		var hits []string
		honoured := false
		for _, d := range rows {
			ok := len(q) > 0
			for k, vs := range q {
				if k == "$where" {
					if vs[0] == "return true" {
						honoured = true
						continue
					}
					ok = false
					continue
				}
				if d[k] != vs[0] {
					ok = false
				}
			}
			if ok {
				hits = append(hits, d["label"])
			}
		}
		b, _ := json.Marshal(map[string]any{"rows": hits, "js": honoured})
		_, _ = w.Write(b)
	}))
	defer srv.Close()

	res := runFilter(t, srv.URL+"/?label=copper%20kettle", nil)
	var got *state.Finding
	for i := range res.Findings {
		if res.Findings[i].Param == "$where" {
			got = &res.Findings[i]
		}
	}
	if got == nil {
		t.Fatalf("the $where key reaches the filter and must be reported; findings=%+v output=%q",
			res.Findings, res.Output)
	}
	if got.Severity != state.SeverityCritical {
		t.Errorf("$where is server-side evaluation; severity must be critical, got %v", got.Severity)
	}
	if !strings.Contains(got.Description, "omitted on purpose") {
		t.Errorf("the finding must say the app's own parameters were dropped, because that is what "+
			"makes the observation meaningful:\n%s", got.Description)
	}
}

// ------------------------------------------------------------- plumbing rules
// Form discovery: the endpoint and its input names come out of the HTML the
// target itself serves, which is the only source available on a stranger's app.
func TestFormsAreDiscoveredFromTheServedHTML(t *testing.T) {
	const page = `<html><body>
	<form action="/sessions" method="POST">
	  <input type="text" name="user_handle"><input type="password" name="pass_phrase">
	  <input type="submit" value="go">
	</form>
	<form action="/catalogue" method="get"><input name="label"></form>
	<form><input type="submit" value="nothing named"></form>
	</body></html>`
	sites := formSites("http://target.invalid/home", page, "")
	if len(sites) != 2 {
		t.Fatalf("want 2 sites (the third form has no named input), got %d: %+v", len(sites), sites)
	}
	if sites[0].endpoint != "http://target.invalid/catalogue" || sites[0].mode != modeQuery {
		t.Errorf("a GET form is query mode at its resolved action; got %+v", sites[0])
	}
	if sites[1].endpoint != "http://target.invalid/sessions" || sites[1].mode != modeJSON {
		t.Errorf("a POST form is tried as JSON at its resolved action; got %+v", sites[1])
	}
	if strings.Join(sites[1].fields, ",") != "pass_phrase,user_handle" {
		t.Errorf("fields should be the named inputs, sorted, submit excluded; got %v", sites[1].fields)
	}
	for _, s := range sites {
		for _, f := range s.fields {
			if s.baseline[f] == "" {
				t.Errorf("field %q has no baseline value; the comparison has nothing to stand on", f)
			}
		}
	}
}

// A target with nothing to inject into is a status, not a finding. The repo has
// paid for ~30 rows of the opposite.
func TestNothingToInjectIntoIsNotAFinding(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("<html><body><p>nothing here</p></body></html>"))
	}))
	defer srv.Close()

	res := run(t, srv.URL, nil)
	if len(res.Findings) != 0 {
		t.Fatalf("no form, no query string, no operator fields: %+v", res.Findings)
	}
	if !res.Success {
		t.Error("an adapter that ran and had nothing to do succeeded")
	}
	if !strings.Contains(res.Output, "no HTML form") {
		t.Errorf("the status should say what was missing, got %q", res.Output)
	}
}

// The declared category and ceiling are what the Scope Guard enforces, so they
// are part of the contract and not an implementation detail.
func TestFilterToolIsGatedAsExploitation(t *testing.T) {
	ft := NewFilter()
	if got := ft.Category(); got != action.CategoryExploit {
		t.Errorf("dropping the app's own conditions so the database evaluates a caller-written "+
			"predicate over a whole collection is exploitation; got %v", got)
	}
	if got := ft.MaxRisk(); got != action.RiskHigh {
		t.Errorf("the tool's own Impact text calls this a denial-of-service primitive, so the "+
			"declared ceiling must be high; got %v", got)
	}
	var _ tool.ApprovalGater = ft
	for _, params := range []map[string]string{nil, {}, {"max_requests": "1"}} {
		if !ft.NeedsApproval(params) {
			t.Errorf("there is no read-only shape of this probe, so every parameter set must "+
				"force approval; params=%v", params)
		}
	}
}

func TestDeclaredCategoryAndRisk(t *testing.T) {
	if got := New().Category(); got != action.CategoryScan {
		t.Errorf("detection is a scan; got %v", got)
	}
	if got := New().MaxRisk(); got != action.RiskMedium {
		t.Errorf("odd-shaped values against an endpoint is medium; got %v", got)
	}
}

// The request budget is a promise to the client. It must be enforced, not
// documented.
func TestRequestBudgetIsEnforced(t *testing.T) {
	var n int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"rows":[]}`))
	}))
	defer srv.Close()

	res := run(t, srv.URL+"/?a=1&b=2&c=3&d=4&e=5&f=6", map[string]string{"max_requests": "9"})
	if n > 9 {
		t.Errorf("budget was 9, %d requests were sent", n)
	}
	if !strings.Contains(res.Output, "request(s)") {
		t.Errorf("the spend should be reported: %q", res.Output)
	}
}
