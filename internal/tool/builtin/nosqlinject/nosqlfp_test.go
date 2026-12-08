package nosqlinject

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/state"
)

// THE FALSE-POSITIVE CORPUS, from the adversarial audit of this branch.
//
// Every server in this file is NOT vulnerable (except the last one, which is
// vulnerable but is not an authentication boundary). Each was found by an
// adversarial auditor to produce a confident, validated finding from this
// package, and each is the shape that costs an operator their credibility: a
// High or a Critical on an application that is doing the right thing.
//
// The decision rule these pin is DIRECTION. "The response changed" is not
// injection: a response that changed into a REFUSAL the baseline did not have is
// evidence of validation, and an operator-shaped payload whose EQUIVALENT
// semantics (an $eq object that means exactly what the baseline scalar meant)
// does not read like the baseline was never interpreted as a query at all.
//
// runAll is deliberately "every detector in this package": the FP must not be
// fixable by moving the claim from one tool to another.
func runAll(t *testing.T, target string, params map[string]string) ([]state.Finding, string) {
	t.Helper()
	var fs []state.Finding
	var out []string
	for _, tl := range []interface {
		Execute(context.Context, action.Action) (action.Result, error)
	}{New(), NewFilter()} {
		res, err := tl.Execute(context.Background(), action.Action{
			ID: "fp1", Target: target, Params: params,
		})
		if err != nil {
			t.Fatalf("Execute: %v", err)
		}
		fs = append(fs, res.Findings...)
		out = append(out, res.Output)
	}
	return fs, strings.Join(out, "\n")
}

// FP CLASS 1, the most damaging one: an app implementing the RECOMMENDED
// MITIGATION. It refuses $-prefixed keys and non-string values — by TYPE, which
// is what express-mongo-sanitize, a joi/zod schema and a typed DTO all do — and
// says so with a distinct 400. The baseline is a 401, the control (the same
// bytes as a JSON string) is a 401, and the probe is a 400 "illegal key".
//
// The brace-rejection guard cannot catch this, because that guard is a VALUE
// check and a type rejection only ever moves the PROBE. Reported three times as
// "NoSQL operator injection ... [high] validated=true" before the direction gate.
func TestTypeRejectingLoginIsNotClaimed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		flt := readJSON(r)
		w.Header().Set("Content-Type", "application/json")
		for k, v := range flt {
			if strings.HasPrefix(k, "$") {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error": "illegal key in request"}`))
				return
			}
			if _, ok := v.(string); !ok {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error": "illegal key in request"}`))
				return
			}
		}
		if flt["username"] == "maya" && flt["password"] == "s3kret" {
			_, _ = w.Write([]byte(`{"ok": true}`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"ok": false}`))
	}))
	defer srv.Close()

	fs, out := runAll(t, srv.URL, map[string]string{
		"mode": modeJSON, "fields": "username,password",
	})
	if len(fs) != 0 {
		t.Fatalf("this app implements the mitigation: it refuses $-keys and non-string types. "+
			"A 400 the baseline did not have is validation, not injection. %d finding(s): %+v\noutput:\n%s",
			len(fs), fs, out)
	}
}

// FP CLASS 2: a WAF / policy layer in front of an app that has no document store
// at all. Any parameter NAME containing "$" is refused with a 403. Baseline 200,
// control (a benign bracketed key) 200, probe 403 — which was reported as a
// High per-field injection AND a Critical "$where (server-side JavaScript)".
//
// A Critical claim of server-side JavaScript execution whose only evidence is a
// 403 is the single most report-destroying finding this package could emit.
func TestDollarKeyWAFIsNotClaimed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		for k := range r.URL.Query() {
			if strings.Contains(k, "$") {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"error":"blocked by policy"}`))
				return
			}
		}
		_, _ = w.Write([]byte(`{"count": 0}`))
	}))
	defer srv.Close()

	fs, out := runAll(t, srv.URL+"/?q=widget", nil)
	if len(fs) != 0 {
		t.Fatalf("a policy layer refusing $-prefixed parameter names is a CONTROL, not a "+
			"vulnerability, and nothing here evaluates JavaScript. %d finding(s): %+v\noutput:\n%s",
			len(fs), fs, out)
	}
}

// FP CLASS 3: input validation that rejects braces, with a 422. Every per-field
// guard correctly abandoned this app — and the filter-level $expr probe still
// produced a High, because the filter-level baseline sent "return true" (no
// braces) while the $expr probe sent {"$eq":[1,1]} (braces). The two legs
// differed in CONTENT, which breaks the package's central claim that only the
// SHAPE differs. Each filter operator now carries its OWN control value.
func TestBraceRejectingEndpointIsNotClaimed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		for _, vs := range r.URL.Query() {
			for _, v := range vs {
				if strings.ContainsAny(v, "{}[]:") {
					w.WriteHeader(http.StatusUnprocessableEntity)
					_, _ = w.Write([]byte(`{"error":"invalid characters"}`))
					return
				}
			}
		}
		_, _ = w.Write([]byte(`{"count": 0}`))
	}))
	defer srv.Close()

	fs, out := runAll(t, srv.URL+"/?q=widget", nil)
	if len(fs) != 0 {
		t.Fatalf("brace-rejecting validation refused the probe and the control alike; a filter "+
			"operator's control must carry that operator's OWN value or the legs differ in "+
			"content. %d finding(s): %+v\noutput:\n%s", len(fs), fs, out)
	}
}

// FP CLASS 4, severity inflation rather than a pure false positive: a PUBLIC,
// unauthenticated catalogue lookup that answers 404 when the item is absent —
// the ordinary REST not-found idiom. It really is injectable, so it must still
// be reported; it is not an authentication boundary, so "Authentication/
// authorization bypass ... [critical]" is a lie with a severity rating on it.
func TestPublic404LookupIsNotAnAuthBypass(t *testing.T) {
	rows := []map[string]string{{"id": "HL-4120"}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		flt := bracketQS(r)
		w.Header().Set("Content-Type", "application/json")
		for _, d := range rows {
			if len(flt) > 0 && mongoish(d, flt) {
				b, _ := json.Marshal(map[string]any{"found": true, "id": d["id"]})
				_, _ = w.Write(b)
				return
			}
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"found": false}`))
	}))
	defer srv.Close()

	fs, out := runAll(t, srv.URL+"/?id=HL-4120", nil)
	if len(fs) == 0 {
		t.Fatalf("this lookup IS injectable and must still be reported; the fix must not blind "+
			"the detector. output:\n%s", out)
	}
	for _, f := range fs {
		if f.Severity == state.SeverityCritical {
			t.Errorf("404-for-not-found is not an authorization boundary, so a 404 -> 200 is not "+
				"a bypass and must not be Critical: %q\n%s", f.Title, f.Evidence)
		}
		if strings.Contains(strings.ToLower(f.Title), "bypass") {
			t.Errorf("no authentication exists on this endpoint, so no bypass can be claimed: %q",
				f.Title)
		}
	}
}

// FP CLASS 5: a SOFT type rejector. It refuses the operator shape exactly as the
// hardened app above does, but says so with a 200 and a generic body instead of
// a 400 — which plenty of frameworks and most error-swallowing middlewares do.
//
// The direction test cannot see this one: the status went 401 -> 200, which looks
// like a successful authentication. It is caught ONLY by the semantic control:
// {"$eq":"<fresh token>"} is an operator object that means exactly what the
// baseline scalar meant, and an endpoint that evaluated it as a predicate would
// answer it like the baseline. This endpoint answers it like the probe, because
// what it reacts to is the SHAPE.
//
// This is the test that mutation-isolates the semantic leg, and it also pins the
// worst possible version of the bug: a 401 -> 200 would be reported Critical.
func TestSoftTypeRejectorIsNotClaimed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		flt := readJSON(r)
		w.Header().Set("Content-Type", "application/json")
		for k, v := range flt {
			if _, ok := v.(string); !ok || strings.HasPrefix(k, "$") {
				// A 200 that means "no". Ugly, common, and NOT an injection.
				_, _ = w.Write([]byte(`{"ok": false, "error": "invalid input"}`))
				return
			}
		}
		if flt["username"] == "maya" && flt["password"] == "s3kret" {
			_, _ = w.Write([]byte(`{"ok": true}`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"ok": false}`))
	}))
	defer srv.Close()

	fs, out := runAll(t, srv.URL, map[string]string{
		"mode": modeJSON, "fields": "username,password",
	})
	if len(fs) != 0 {
		t.Fatalf("this app rejects the nested object and answers 200 with a generic body; the "+
			"status went 401 -> 200, so only the semantic control can tell it from a bypass. "+
			"%d finding(s): %+v\noutput:\n%s", len(fs), fs, out)
	}
}

// FP CLASS 6: a filter-level key that is ACCEPTED AND IGNORED. Unknown
// $-prefixed keys land in the filter and are then evaluated by nothing, so the
// query degenerates to "no conditions" and returns everything — while a benign
// key is treated as a field predicate and matches nothing. The response
// therefore changes under the $-prefixed key, with no evaluation anywhere.
//
// Caught ONLY by the TRUE/FALSE confirmation: a key that is evaluated answers
// the false side like the no-match baseline, and this one answers both sides
// identically. The lab's own $expr surface behaves this way, which is why the
// lane's two unjudgeable $expr findings disappeared with this rule.
func TestFilterKeyAcceptedButIgnoredIsNotClaimed(t *testing.T) {
	rows := []map[string]string{{"label": "copper kettle"}, {"label": "brass ferrule"}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var hits []string
		for _, d := range rows {
			ok := true
			for k, vs := range r.URL.Query() {
				if strings.HasPrefix(k, "$") {
					continue // accepted into the filter, evaluated by nothing
				}
				if d[k] != vs[0] {
					ok = false
				}
			}
			if ok {
				hits = append(hits, d["label"])
			}
		}
		b, _ := json.Marshal(map[string]any{"rows": hits})
		_, _ = w.Write(b)
	}))
	defer srv.Close()

	fs, out := runAll(t, srv.URL+"/?label=copper%20kettle", nil)
	for _, f := range fs {
		if strings.HasPrefix(f.Param, "$") {
			t.Errorf("the $-prefixed key reached the filter and was IGNORED — both the true and "+
				"the false side of the predicate returned every row — so nothing was shown to be "+
				"evaluated and no filter-level claim may be made: %q\n%s", f.Title, f.Evidence)
		}
	}
	if !strings.Contains(out, "answer both ways") {
		t.Errorf("the abandonment reason should be reported, not swallowed:\n%s", out)
	}
}

// FP CLASS 7: a signature WAF in front of an app with NO document store, whose
// blocklist is the classic NoSQL-injection operator set ($ne, $gt, $regex, $in,
// $where) and does NOT list $eq. Behind it the app compares two strings, so a
// nested object simply fails to equal the stored value and the answer is the
// ordinary 401.
//
// The semantic control cannot see this one: {"$eq":...} is not on the blocklist,
// reaches the app, matches nothing and reads exactly like the baseline. Only the
// DIRECTION test stops it — the probe came back 403 where the baseline was 401,
// and a status the baseline never returned is a refusal.
//
// This is the test that mutation-isolates the per-field direction gate.
func TestSignatureWAFBlockingOnlyTheProbeOperatorsIsNotClaimed(t *testing.T) {
	blocked := map[string]bool{"$ne": true, "$gt": true, "$regex": true, "$in": true, "$where": true}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
		w.Header().Set("Content-Type", "application/json")
		var doc map[string]any
		_ = json.Unmarshal(body, &doc)
		// A sanitizer middleware, which inspects the PARSED body the way
		// express-mongo-sanitize does — so a string that merely CONTAINS "$ne"
		// is data and passes, and only a real nested operator object is refused.
		// Its blocklist is the classic probe set and does not list $eq.
		for _, v := range doc {
			obj, ok := v.(map[string]any)
			if !ok {
				continue
			}
			for k := range obj {
				if blocked[k] {
					w.WriteHeader(http.StatusForbidden)
					_, _ = w.Write([]byte(`{"error":"request blocked"}`))
					return
				}
			}
		}
		// A plain string comparison. A nested object is not a string, so it
		// cannot match, and nothing here is a query predicate.
		if u, ok := doc["username"].(string); ok && u == "maya" {
			if pw, ok := doc["password"].(string); ok && pw == "s3kret" {
				_, _ = w.Write([]byte(`{"ok": true}`))
				return
			}
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"ok": false}`))
	}))
	defer srv.Close()

	fs, out := runAll(t, srv.URL, map[string]string{
		"mode": modeJSON, "fields": "username,password",
	})
	if len(fs) != 0 {
		t.Fatalf("a signature WAF refused the probe operators and the app behind it compares "+
			"strings; the 401 -> 403 is a refusal, not an injection. %d finding(s): %+v\noutput:\n%s",
			len(fs), fs, out)
	}
	if !strings.Contains(out, "REFUSED") {
		t.Errorf("the direction-test abandonment should be reported, not swallowed:\n%s", out)
	}
}

// FP CLASS 8: the same thing one layer up — a WAF rule aimed at the $where
// payload itself ("$where carrying return true"), in front of a search endpoint
// that has no filter at all and answers identically whatever it is sent.
//
// The TRUE/FALSE confirmation cannot see this one: the false side ("return
// false") is not what the rule matches, so it sails through and reads exactly
// like the baseline — the shape the confirmation is looking for. Only the
// direction test stops the Critical, because the TRUE probe came back 403 where
// the baseline was 200.
//
// This is the test that mutation-isolates the filter-level direction gate.
func TestFilterWAFBlockingTheWherePayloadIsNotClaimed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if v := r.URL.Query().Get("$where"); strings.Contains(strings.ToLower(v), "return true") {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"blocked by policy"}`))
			return
		}
		// No filter, no store: the answer never depends on the request.
		_, _ = w.Write([]byte(`{"count": 0}`))
	}))
	defer srv.Close()

	fs, out := runAll(t, srv.URL+"/?q=widget", nil)
	for _, f := range fs {
		if strings.HasPrefix(f.Param, "$") {
			t.Errorf("a WAF rule matching the $where payload is a control; nothing here evaluates "+
				"JavaScript and a 403 is not evidence that it does: %q\n%s", f.Title, f.Evidence)
		}
	}
	if !strings.Contains(out, "REFUSED") {
		t.Errorf("the direction-test abandonment should be reported, not swallowed:\n%s", out)
	}
}

// The filter-level control has to carry THE OPERATOR'S OWN VALUE, or the two
// legs differ in content (braces, colons, brackets) and any validator that
// rejects those characters produces a finding about its own validation. The
// first version of this adapter sent "return true" as the control for every
// operator while probing $expr with {"$eq":[1,1]}.
//
// Asserted against the WIRE, not against the prose: the recorded requests must
// contain a benign-key request carrying each operator's own true value.
func TestFilterControlCarriesTheOperatorsOwnValue(t *testing.T) {
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.URL.RawQuery)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"count": 0}`))
	}))
	defer srv.Close()

	_ = runFilter(t, srv.URL+"/?q=widget", nil)
	for _, fo := range filterOperators {
		found := 0
		for _, q := range seen {
			vals, err := url.ParseQuery(q)
			if err != nil {
				continue
			}
			for k, vs := range vals {
				if strings.HasPrefix(k, "tytoctl") && len(vs) > 0 && vs[0] == fo.trueValue {
					found++
				}
			}
		}
		// Two: the comparison baseline AND the determinism baseline. Both are
		// compared against the probe, so a shared value in either one puts
		// content back into the differential.
		if found < 2 {
			t.Errorf("%d of the 2 benign-key control requests carried %q, the value probed under "+
				"%s — so a control and the probe differ in CONTENT, not only in the key. requests "+
				"sent:\n%s", found, fo.trueValue, fo.key, strings.Join(seen, "\n"))
		}
	}
}
