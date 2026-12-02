package rewrite

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func mustParse(t *testing.T, src string) *Engine {
	t.Helper()
	eng, err := Parse([]byte(src))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return eng
}

func req(t *testing.T, method, rawURL, ctype, body string) *http.Request {
	t.Helper()
	var r *http.Request
	var err error
	if body == "" {
		r, err = http.NewRequest(method, rawURL, nil)
	} else {
		r, err = http.NewRequest(method, rawURL, strings.NewReader(body))
	}
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if ctype != "" {
		r.Header.Set("Content-Type", ctype)
	}
	return r
}

func bodyOf(t *testing.T, r *http.Request) string {
	t.Helper()
	if r.Body == nil {
		return ""
	}
	b, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return string(b)
}

// E5's done-when, part one: a rule injects a bearer token into every matching
// request, and the trace says which rule fired.
func TestAuthInjectionFiresOnEveryMatchingRequest(t *testing.T) {
	eng := mustParse(t, `
rules:
  - name: inject-bearer
    match:
      hosts: ["127.0.0.1:8080"]
      path_prefix: /api
    set_headers:
      Authorization: "Bearer TOKEN-VALUE"
`)
	for _, path := range []string{"/api/user", "/api/orders?page=2", "/api/"} {
		r := req(t, http.MethodGet, "http://127.0.0.1:8080"+path, "", "")
		fired, err := eng.Apply(r)
		if err != nil {
			t.Fatalf("Apply: %v", err)
		}
		if len(fired) != 1 || fired[0].Rule != "inject-bearer" {
			t.Fatalf("%s: trace = %+v, want one inject-bearer firing", path, fired)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer TOKEN-VALUE" {
			t.Errorf("%s: Authorization = %q", path, got)
		}
		if fired[0].Changes[0] != "set header Authorization" {
			t.Errorf("%s: change = %q", path, fired[0].Changes[0])
		}
	}

	// Out of the matched prefix: no firing, no header.
	r := req(t, http.MethodGet, "http://127.0.0.1:8080/search?q=x", "", "")
	fired, err := eng.Apply(r)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if len(fired) != 0 || r.Header.Get("Authorization") != "" {
		t.Errorf("non-matching request was rewritten: %+v", fired)
	}

	// A different host is a different engagement surface: it must not match.
	r = req(t, http.MethodGet, "http://10.0.0.1:8080/api/user", "", "")
	if fired, _ := eng.Apply(r); len(fired) != 0 {
		t.Errorf("host match ignored: %+v", fired)
	}
}

// E5's done-when, part two: the trace must never carry the injected VALUE. The
// rules that matter most are the ones holding credentials.
func TestTraceNamesFieldsNeverValues(t *testing.T) {
	eng := mustParse(t, `
rules:
  - name: pin-session
    match:
      path_prefix: /pay
    set_headers:
      Cookie: "session=SUPERSECRET"
    set_query:
      tenant: "VICTIM-ORG"
    set_form:
      password: "Password123!"
  - name: swap-account
    match:
      path_prefix: /api
    body_replace:
      - from: '"account":"mine"'
        to: '"account":"VICTIM-1002"'
`)
	form := req(t, http.MethodPost, "http://127.0.0.1:8080/pay?tenant=1",
		"application/x-www-form-urlencoded", "password=old&email=me@example.com")
	json := req(t, http.MethodPost, "http://127.0.0.1:8080/api/tx",
		"application/json", `{"account":"mine"}`)

	var lines []string
	for _, r := range []*http.Request{form, json} {
		fired, err := eng.Apply(r)
		if err != nil {
			t.Fatalf("Apply: %v", err)
		}
		if len(fired) != 1 {
			t.Fatalf("trace = %+v, want exactly one firing", fired)
		}
		lines = append(lines, fired[0].String())
	}

	all := strings.Join(lines, " | ")
	for _, secret := range []string{"SUPERSECRET", "VICTIM-ORG", "Password123!", "VICTIM-1002"} {
		if strings.Contains(all, secret) {
			t.Errorf("trace leaked %q: %s", secret, all)
		}
	}
	for _, want := range []string{"set header Cookie", "set query tenant", "set form field password", "body replacement 1 applied"} {
		if !strings.Contains(all, want) {
			t.Errorf("trace missing %q: %s", want, all)
		}
	}
	// And the mutations did happen.
	if got := bodyOf(t, json); got != `{"account":"VICTIM-1002"}` {
		t.Errorf("json body = %q", got)
	}
}

func TestTenantSwitchingRewritesQueryAndForm(t *testing.T) {
	eng := mustParse(t, `
rules:
  - name: switch-tenant
    match:
      has_query: tenant
    set_query:
      tenant: "2"
    remove_query: ["debug"]
`)
	r := req(t, http.MethodGet, "http://h/api?tenant=1&debug=1&keep=yes", "", "")
	if _, err := eng.Apply(r); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	q := r.URL.Query()
	if q.Get("tenant") != "2" {
		t.Errorf("tenant = %q, want 2", q.Get("tenant"))
	}
	if q.Has("debug") {
		t.Error("debug was not removed")
	}
	if q.Get("keep") != "yes" {
		t.Error("an unrelated parameter was lost")
	}
}

func TestFormRewriteKeepsBodyReadableAndLengthHonest(t *testing.T) {
	eng := mustParse(t, `
rules:
  - name: elevate
    match:
      methods: [POST]
    set_form:
      role: admin
    remove_form: [csrf]
`)
	r := req(t, http.MethodPost, "http://h/save", "application/x-www-form-urlencoded", "role=user&csrf=abc&name=x")
	if _, err := eng.Apply(r); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	body := bodyOf(t, r)
	vals, err := url.ParseQuery(body)
	if err != nil {
		t.Fatalf("rewritten body is not a form: %q", body)
	}
	if vals.Get("role") != "admin" || vals.Has("csrf") || vals.Get("name") != "x" {
		t.Errorf("rewritten form = %q", body)
	}
	if r.ContentLength != int64(len(body)) {
		t.Errorf("ContentLength = %d, body is %d bytes", r.ContentLength, len(body))
	}
	// GetBody must work: the evidence recorder uses it to archive the body
	// without consuming it. A rewrite that breaks GetBody loses the proof.
	rc, err := r.GetBody()
	if err != nil {
		t.Fatalf("GetBody: %v", err)
	}
	again, _ := io.ReadAll(rc)
	if string(again) != body {
		t.Errorf("GetBody returned %q, want %q", again, body)
	}
}

func TestFormRuleOnNonFormBodySaysSoInsteadOfSilentlyDoingNothing(t *testing.T) {
	eng := mustParse(t, `
rules:
  - name: elevate
    match: {}
    set_form:
      role: admin
`)
	r := req(t, http.MethodPost, "http://h/api", "application/json", `{"role":"user"}`)
	fired, err := eng.Apply(r)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if len(fired) != 1 || !strings.Contains(fired[0].String(), "not form-encoded") {
		t.Fatalf("trace = %+v, want a skip note", fired)
	}
	if bodyOf(t, r) != `{"role":"user"}` {
		t.Error("a form rule mutated a JSON body")
	}
}

func TestBodyReplaceWorksOnJSONAndLeavesOtherRequestsAlone(t *testing.T) {
	eng := mustParse(t, `
rules:
  - name: idor
    match:
      body_contains: '"account_id":"1001"'
    body_replace:
      - from: '"account_id":"1001"'
        to: '"account_id":"1002"'
`)
	r := req(t, http.MethodPost, "http://h/api/tx", "application/json", `{"account_id":"1001","amt":5}`)
	fired, err := eng.Apply(r)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if len(fired) != 1 {
		t.Fatalf("trace = %+v", fired)
	}
	if got := bodyOf(t, r); got != `{"account_id":"1002","amt":5}` {
		t.Errorf("body = %q", got)
	}

	other := req(t, http.MethodPost, "http://h/api/tx", "application/json", `{"account_id":"9999"}`)
	if fired, _ := eng.Apply(other); len(fired) != 0 {
		t.Errorf("body_contains matched the wrong request: %+v", fired)
	}
	if got := bodyOf(t, other); got != `{"account_id":"9999"}` {
		t.Errorf("non-matching body was mutated: %q", got)
	}
}

func TestRulesApplyInFileOrder(t *testing.T) {
	eng := mustParse(t, `
rules:
  - name: first
    match: {}
    set_headers:
      X-Stage: "one"
  - name: second
    match: {}
    set_headers:
      X-Stage: "two"
`)
	r := req(t, http.MethodGet, "http://h/", "", "")
	fired, err := eng.Apply(r)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if len(fired) != 2 || fired[0].Rule != "first" || fired[1].Rule != "second" {
		t.Fatalf("trace = %+v, want first then second", fired)
	}
	if r.Header.Get("X-Stage") != "two" {
		t.Errorf("later rule did not win: %q", r.Header.Get("X-Stage"))
	}
	if eng.Count() != 2 {
		t.Errorf("Count = %d", eng.Count())
	}
	if names := eng.Names(); names[0] != "first" || names[1] != "second" {
		t.Errorf("Names = %v", names)
	}
}

func TestMatchSelectors(t *testing.T) {
	eng := mustParse(t, `
rules:
  - name: narrow
    match:
      methods: [POST, PUT]
      path_regex: '^/api/v[0-9]+/orders$'
      has_header: X-Requested-With
      header_equals:
        X-Env: staging
    set_headers:
      X-Hit: "1"
`)
	hit := func(method, path string, hdrs map[string]string) bool {
		r := req(t, method, "http://h"+path, "", "")
		for k, v := range hdrs {
			r.Header.Set(k, v)
		}
		fired, err := eng.Apply(r)
		if err != nil {
			t.Fatalf("Apply: %v", err)
		}
		return len(fired) == 1
	}
	full := map[string]string{"X-Requested-With": "XMLHttpRequest", "X-Env": "staging"}
	if !hit(http.MethodPost, "/api/v2/orders", full) {
		t.Error("a request satisfying every selector did not match")
	}
	if hit(http.MethodGet, "/api/v2/orders", full) {
		t.Error("method selector ignored")
	}
	if hit(http.MethodPost, "/api/orders", full) {
		t.Error("path_regex selector ignored")
	}
	if hit(http.MethodPost, "/api/v2/orders", map[string]string{"X-Env": "staging"}) {
		t.Error("has_header selector ignored")
	}
	if hit(http.MethodPost, "/api/v2/orders", map[string]string{"X-Requested-With": "x", "X-Env": "prod"}) {
		t.Error("header_equals selector ignored")
	}
}

func TestRemoveHeaderOnlyTracesWhenItRemovedSomething(t *testing.T) {
	eng := mustParse(t, `
rules:
  - name: strip-cookie
    match: {}
    remove_headers: [Cookie]
`)
	with := req(t, http.MethodGet, "http://h/", "", "")
	with.Header.Set("Cookie", "session=1")
	fired, _ := eng.Apply(with)
	if len(fired) != 1 || with.Header.Get("Cookie") != "" {
		t.Fatalf("cookie not stripped: %+v", fired)
	}
	without := req(t, http.MethodGet, "http://h/", "", "")
	if fired, _ := eng.Apply(without); len(fired) != 0 {
		t.Errorf("a no-op removal was traced as a firing: %+v", fired)
	}
}

func TestParseRejectsUnusableRuleFiles(t *testing.T) {
	cases := map[string]string{
		"no rules":        "rules: []",
		"missing name":    "rules:\n  - match: {}\n    set_headers:\n      A: b\n",
		"duplicate name":  "rules:\n  - name: a\n    set_headers: {A: b}\n  - name: a\n    set_headers: {A: c}\n",
		"no mutation":     "rules:\n  - name: a\n    match: {path_prefix: /x}\n",
		"bad regex":       "rules:\n  - name: a\n    match: {path_regex: '('}\n    set_headers: {A: b}\n",
		"unknown key":     "rules:\n  - name: a\n    set_headerz: {A: b}\n",
		"not yaml":        "rules: [",
		"empty file":      "",
		"wrong top level": "- name: a\n",
	}
	for name, src := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(src)); err == nil {
				t.Errorf("Parse accepted an unusable rule file")
			}
		})
	}
}

func TestNilEngineAndNilRequestAreSafe(t *testing.T) {
	var eng *Engine
	if fired, err := eng.Apply(req(t, http.MethodGet, "http://h/", "", "")); err != nil || fired != nil {
		t.Errorf("nil engine: %+v %v", fired, err)
	}
	if eng.Count() != 0 {
		t.Error("nil engine Count")
	}
	loaded := mustParse(t, "rules:\n  - name: a\n    set_headers: {A: b}\n")
	if fired, err := loaded.Apply(nil); err != nil || fired != nil {
		t.Errorf("nil request: %+v %v", fired, err)
	}
}

func TestRewriteReturnsNamesForTheProxySeam(t *testing.T) {
	eng := mustParse(t, "rules:\n  - name: inject\n    set_headers: {Authorization: Bearer x}\n")
	names, err := eng.Rewrite(req(t, http.MethodGet, "http://h/", "", ""))
	if err != nil {
		t.Fatalf("Rewrite: %v", err)
	}
	if len(names) != 1 || names[0] != "inject" {
		t.Errorf("Rewrite = %v", names)
	}
}
