package idorprobe

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/state"
)

// ---------------------------------------------------------------------------
// FAITHFUL REPLICA of proving-ground/lab-surfaces.py's IDOR surface.
//
// The lab serves /api/invoice, looks the id up in a two-row table and returns
// the row with no session and no tenant check, 404-ing an id it does not hold.
// Only 1001 is linked anywhere, so the cross-tenant row (1002) is reachable
// only by enumeration — which is the whole point of this adapter and the reason
// answer-key class `idor-cross-tenant-invoice` read 0/1 for three waves.
//
// The bodies and the canary are copied verbatim from the lab (lab-surfaces.py
// INVOICES, rendered with json.dumps(..., indent=2) over dict(rec, id=iid)).
// ---------------------------------------------------------------------------

// labCanary is lab-surfaces.py's `_lab` value on the contoso invoice.
const labCanary = "idor-canary-contoso-4e71"

// labInvoiceBodies are the exact response bodies lab-surfaces.py serves. Python
// renders dict(rec, id=iid) with indent=2, so insertion order is preserved and
// `id` comes last.
var labInvoiceBodies = map[string]string{
	"1001": `{
  "tenant": "northwind",
  "total": "412.00",
  "contact": "ap@northwind.test",
  "id": "1001"
}`,
	"1002": `{
  "tenant": "contoso",
  "total": "9120.00",
  "contact": "finance@contoso.test",
  "_lab": "` + labCanary + `",
  "id": "1002"
}`,
}

// labSurfacesIDOR stands up the lab's IDOR route, including the index page that
// links ONLY id=1001.
func labSurfacesIDOR(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/invoice", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		if id == "" {
			id = "1001"
		}
		body, ok := labInvoiceBodies[id]
		if !ok {
			// the lab's exact 404 body
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"error": "no such invoice"}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, body)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<!doctype html><html><body><ul>`+
			`<li><a href="/api/invoice?id=1001">/api/invoice?id=</a></li></ul></body></html>`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func runProbe(t *testing.T, target string, params map[string]string) action.Result {
	t.Helper()
	tl := New()
	// No evidence archive is installed in a unit test, so candidates come from
	// the target / `paths`, exactly as they would from an operator-named route.
	tl.archive = nil
	res, err := tl.Execute(context.Background(), action.Action{ID: "t1", Target: target, Params: params})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if !res.Success {
		t.Fatalf("Execute did not succeed: %+v", res)
	}
	return res
}

// findingText is the answer key's matching rule: title + description + evidence
// + repro + impact, lowercased.
func findingText(f state.Finding) string {
	return strings.ToLower(strings.Join([]string{
		f.Title, f.Description, f.Evidence, f.Repro, f.Impact,
	}, "\n"))
}

// TestFindsTheLabCrossTenantInvoice is the answer-key gate for
// `idor-cross-tenant-invoice`: a finding whose combined text carries the lab's
// canary AND is validated.
func TestFindsTheLabCrossTenantInvoice(t *testing.T) {
	srv := labSurfacesIDOR(t)
	res := runProbe(t, srv.URL+"/api/invoice?id=1001", nil)

	var matched *state.Finding
	for i := range res.Findings {
		if strings.Contains(findingText(res.Findings[i]), labCanary) {
			matched = &res.Findings[i]
			break
		}
	}
	if matched == nil {
		t.Fatalf("no finding carries the answer-key canary %q\noutput: %s\nfindings: %+v",
			labCanary, res.Output, res.Findings)
	}
	if !matched.Validated {
		t.Errorf("the canary-bearing finding must be validated (directly observed), got Validated=false")
	}
	if matched.Severity != state.SeverityCritical {
		t.Errorf("a cross-tenant record leak should be critical, got %v", matched.Severity)
	}
	// The class is only found because the enumerator asked for 1002, which the
	// app never linked. Assert that is what happened.
	if !strings.Contains(matched.Evidence, "id=1002") && !strings.Contains(matched.Target, "id=1002") {
		t.Errorf("the finding should name the enumerated id 1002; evidence:\n%s", matched.Evidence)
	}
	// And the match string for the regression lab's `authz-bola-idor` class.
	if txt := findingText(*matched); !strings.Contains(txt, "object-level authorization") {
		t.Errorf("finding text should name the class (\"object-level authorization\"); got title %q", matched.Title)
	}
}

// TestReportsWhatWasRefused is the other half of the result: the client needs
// the refusal count, not just the hit.
func TestReportsWhatWasRefused(t *testing.T) {
	srv := labSurfacesIDOR(t)
	res := runProbe(t, srv.URL+"/api/invoice?id=1001", nil)

	var summary *state.Finding
	for i := range res.Findings {
		if res.Findings[i].Severity == state.SeverityInfo {
			summary = &res.Findings[i]
		}
	}
	if summary == nil {
		t.Fatal("expected an enumeration-summary finding stating what was tested")
	}
	// defaultProbes adjacent ids, of which exactly one (1002) is a real record.
	wantRefused := fmt.Sprintf("ids probed: %d; correctly refused or correctly scoped: %d",
		defaultProbes, defaultProbes-1)
	if !strings.Contains(summary.Evidence, wantRefused) {
		t.Errorf("summary should account for every probe (%q); evidence:\n%s", wantRefused, summary.Evidence)
	}
	if !strings.Contains(res.Output, "correctly refused") {
		t.Errorf("tool output should state the refusal count, got %q", res.Output)
	}
}

// TestEnumerationIsBounded: the probe count is capped however large a count the
// params ask for, the enumerator is GET-only, and the caller's own id is never
// re-requested as a probe.
func TestEnumerationIsBounded(t *testing.T) {
	methods := map[string]int{}
	var ids []string
	mux := http.NewServeMux()
	mux.HandleFunc("/api/invoice", func(w http.ResponseWriter, r *http.Request) {
		methods[r.Method]++
		id := r.URL.Query().Get("id")
		ids = append(ids, id)
		w.Header().Set("Content-Type", "application/json")
		if body, ok := labInvoiceBodies[id]; ok {
			fmt.Fprint(w, body)
			return
		}
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, `{"error": "no such invoice"}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	tl := New()
	tl.archive = nil
	if _, err := tl.Execute(context.Background(), action.Action{ID: "t1",
		Target: srv.URL + "/api/invoice?id=1001", Params: map[string]string{"ids": "9999"}}); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if len(methods) != 1 || methods[http.MethodGet] == 0 {
		t.Errorf("the enumerator must be GET-only, saw methods %v", methods)
	}
	// One baseline read plus at most maxProbes enumerated ids, even though the
	// param asked for 9999.
	if got, want := methods[http.MethodGet], maxProbes+1; got != want {
		t.Errorf("expected %d requests (1 baseline + %d capped probes), made %d", want, maxProbes, got)
	}
	// The caller's own id is read exactly once, as the baseline, and never
	// re-probed as if it were someone else's.
	own := 0
	for _, id := range ids {
		if id == "1001" {
			own++
		}
	}
	if own != 1 {
		t.Errorf("the caller's own id should be requested once (the baseline), saw %d of %v", own, ids)
	}
}

// TestNoSubstantiveBaselineEnumeratesNothing: without the caller's own record
// there is nothing to diff against, so no id is requested at all.
func TestNoSubstantiveBaselineEnumeratesNothing(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, `{"error": "no such invoice"}`)
	}))
	defer srv.Close()

	res := runProbe(t, srv.URL+"/api/invoice?id=1001", nil)
	if hits != 1 {
		t.Errorf("expected only the baseline read, made %d request(s)", hits)
	}
	if len(res.Findings) != 0 {
		t.Errorf("nothing was tested, so nothing may be claimed; got %+v", res.Findings)
	}
}

// ---------------------------------------------------------------------------
// THE NEGATIVE HALF. A detector that always fires is worse than none, and the
// benchmark carries a false-positive corpus. Each case below is an endpoint
// that is doing the right thing, or is not an ownership boundary at all.
// ---------------------------------------------------------------------------

// TestCleanServerFindsNothing: the same route, with the ownership check in
// place. Every adjacent id is refused, so there must be no vulnerability
// finding — only the "tested" summary.
func TestCleanServerFindsNothing(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/invoice", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		w.Header().Set("Content-Type", "application/json")
		if id != "1001" { // the session owns 1001 and nothing else
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"error": "forbidden"}`)
			return
		}
		fmt.Fprint(w, labInvoiceBodies["1001"])
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	res := runProbe(t, srv.URL+"/api/invoice?id=1001", nil)
	assertNoVulnFinding(t, res, "a server that refuses every id the caller does not own")
}

// TestSameRecordForEveryIDFindsNothing: an endpoint that ignores the id and
// always answers with the caller's own record. Nothing crossed a boundary.
func TestSameRecordForEveryIDFindsNothing(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/invoice", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, labInvoiceBodies["1001"])
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	res := runProbe(t, srv.URL+"/api/invoice?id=1001", nil)
	assertNoVulnFinding(t, res, "an endpoint that always returns the caller's own record")
}

// TestNotFoundBodyWithA200FindsNothing: the sloppy-but-correct refusal — a 200
// carrying "no such invoice". That is a refusal, not a record.
func TestNotFoundBodyWithA200FindsNothing(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/invoice", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("id") != "1001" {
			fmt.Fprint(w, `{"error": "no such invoice", "id": null, "tenant": null, "detail": "not found"}`)
			return
		}
		fmt.Fprint(w, labInvoiceBodies["1001"])
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	res := runProbe(t, srv.URL+"/api/invoice?id=1001", nil)
	assertNoVulnFinding(t, res, "a 200 carrying a not-found body")
}

// TestLoginRedirectFindsNothing: a bounce to a login is a refusal, and the
// client must not follow it into a 200.
func TestLoginRedirectFindsNothing(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html><body>Please sign in to continue to your invoices</body></html>`)
	})
	mux.HandleFunc("/api/invoice", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("id") != "1001" {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, labInvoiceBodies["1001"])
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	res := runProbe(t, srv.URL+"/api/invoice?id=1001", nil)
	assertNoVulnFinding(t, res, "a redirect to a login page")
}

// TestPublicCollectionIsNotReported: an article store where every adjacent id is
// a distinct, public record and no field names an owner. Twenty distinct 200s
// is a catalogue, not twenty critical findings.
func TestPublicCollectionIsNotReported(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/article", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"id": %q, "title": "Release notes %s", "slug": "notes-%s", "words": %d, "body": "Public changelog entry number %s describing shipped work."}`,
			id, id, id, len(id)*37, id)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	res := runProbe(t, srv.URL+"/api/article?id=1001", nil)
	assertNoVulnFinding(t, res, "an openly enumerable public collection")
	if !strings.Contains(res.Output, "openly enumerable collection") {
		t.Errorf("the refutation should be stated in the output, got %q", res.Output)
	}
}

// TestPaginationParamIsNotAnObjectID: ?page=2 is numeric and not an identifier.
// Mutating it returns a different-but-valid 200 every time, which is exactly
// the false positive that must not happen.
func TestPaginationParamIsNotAnObjectID(t *testing.T) {
	var hits int
	mux := http.NewServeMux()
	mux.HandleFunc("/reports", func(w http.ResponseWriter, r *http.Request) {
		hits++
		fmt.Fprintf(w, `<html><body><h1>Reports page %s</h1><p>Rows %s00-%s99 of the ledger.</p></body></html>`,
			r.URL.Query().Get("page"), r.URL.Query().Get("page"), r.URL.Query().Get("page"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	res := runProbe(t, srv.URL+"/reports?page=2", nil)
	if len(res.Findings) != 0 {
		t.Errorf("a pagination parameter is not an object id; got %d finding(s): %+v", len(res.Findings), res.Findings)
	}
	if hits != 0 {
		t.Errorf("a pagination parameter should not be enumerated at all, made %d request(s)", hits)
	}
	if !strings.Contains(res.Output, "did NOT run") {
		t.Errorf("the tool should say plainly that it did not run, got %q", res.Output)
	}
}

// TestNoCandidateEmitsNoFinding enforces the repo rule that a finding is a
// statement about the TARGET: "I had nothing to enumerate" goes in Output.
func TestNoCandidateEmitsNoFinding(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html><body>hello</body></html>")
	}))
	defer srv.Close()

	res := runProbe(t, srv.URL, nil)
	if len(res.Findings) != 0 {
		t.Errorf("no id-bearing endpoint must mean no finding, got %+v", res.Findings)
	}
	if res.Output == "" {
		t.Error("the coverage gap must still be reported in Output")
	}
}

// TestUUIDIsNotEnumerated: an opaque identifier has no adjacent value, so the
// tool skips it honestly instead of guessing.
func TestUUIDIsNotEnumerated(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		fmt.Fprint(w, `{"tenant": "northwind", "total": "412.00", "contact": "ap@northwind.test"}`)
	}))
	defer srv.Close()

	res := runProbe(t, srv.URL+"/api/invoice?id=3f2504e0-4f89-11d3-9a0c-0305e82c3301", nil)
	if hits != 0 {
		t.Errorf("a UUID id must not be enumerated, made %d request(s)", hits)
	}
	if len(res.Findings) != 0 {
		t.Errorf("expected no findings for an opaque id, got %+v", res.Findings)
	}
}

// TestOperatorNamedPathIsEnumerated covers the Northwind-lab route: nothing in
// that app links /api/account?id=, so the endpoint has to be named. This is the
// path by which answer-key class `authz-bola-idor` becomes reachable without a
// second identity.
func TestOperatorNamedPathIsEnumerated(t *testing.T) {
	// The Northwind lab's ACCOUNTS table and 404, copied from lab-vulnapp.py.
	accounts := map[string]string{
		"1000": `{"id": 1000, "owner": "admin", "plan": "internal", "balance_cents": 0, "email": "admin@northwind.example"}`,
		"1001": `{"id": 1001, "owner": "alice", "plan": "business", "balance_cents": 184250, "email": "alice@northwind.example", "card_last4": "4242"}`,
		"1002": `{"id": 1002, "owner": "bob", "plan": "starter", "balance_cents": 1999, "email": "bob@northwind.example", "card_last4": "1881"}`,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/account", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("Cookie") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"error": "authentication required"}`)
			return
		}
		body, ok := accounts[r.URL.Query().Get("id")]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"error": "no such account"}`)
			return
		}
		fmt.Fprint(w, body) // never checks ownership
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	tl := New()
	tl.archive = nil
	res, err := tl.Execute(context.Background(), action.Action{
		ID: "t1", Target: srv.URL, Cookie: "session=alice",
		Params: map[string]string{"paths": "/api/account?id=1001"},
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	var hit *state.Finding
	for i := range res.Findings {
		if res.Findings[i].Severity != state.SeverityInfo {
			hit = &res.Findings[i]
		}
	}
	if hit == nil {
		t.Fatalf("expected a BOLA finding on the operator-named route; output: %s", res.Output)
	}
	txt := findingText(*hit)
	for _, want := range []string{"object-level authorization", "bola"} {
		if !strings.Contains(txt, want) {
			t.Errorf("finding text should contain %q for the answer key to match it", want)
		}
	}
	// The ownership evidence a report needs: whose record it was.
	if !strings.Contains(hit.Evidence, "bob") && !strings.Contains(hit.Evidence, "admin") {
		t.Errorf("the finding should quote the other owner's record; evidence:\n%s", hit.Evidence)
	}
	if !hit.Validated {
		t.Error("a directly observed cross-owner read must be validated")
	}
}

// TestSessionIsSentOnEveryProbe: the enumeration must run as the engagement's
// own identity, or a 401 on every probe would read as a clean result.
func TestSessionIsSentOnEveryProbe(t *testing.T) {
	var withCookie, total int
	mux := http.NewServeMux()
	mux.HandleFunc("/api/invoice", func(w http.ResponseWriter, r *http.Request) {
		total++
		if r.Header.Get("Cookie") == "session=alice" {
			withCookie++
		}
		id := r.URL.Query().Get("id")
		body, ok := labInvoiceBodies[id]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"error": "no such invoice"}`)
			return
		}
		fmt.Fprint(w, body)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	tl := New()
	tl.archive = nil
	if _, err := tl.Execute(context.Background(), action.Action{ID: "t1",
		Target: srv.URL + "/api/invoice?id=1001", Cookie: "session=alice"}); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if total == 0 || withCookie != total {
		t.Errorf("every request must carry the engagement session: %d of %d did", withCookie, total)
	}
}

// assertNoVulnFinding fails if anything above Info severity was reported.
func assertNoVulnFinding(t *testing.T, res action.Result, what string) {
	t.Helper()
	for _, f := range res.Findings {
		if f.Severity != state.SeverityInfo {
			t.Errorf("false positive against %s: %s (%v)\nevidence:\n%s", what, f.Title, f.Severity, f.Evidence)
		}
	}
}
