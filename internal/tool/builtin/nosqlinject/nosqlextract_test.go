package nosqlinject

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/state"
)

// blindOracle is a found/not-found endpoint whose stored value is NEVER echoed,
// so a $regex predicate is the only channel. secret is unknown to the adapter
// in every sense that matters: nothing in the package names it, and the only
// way the adapter can report it is to have recovered it one character at a time.
func blindOracle(t *testing.T, secret string, count *int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if count != nil {
			*count++
		}
		w.Header().Set("Content-Type", "application/json")
		flt := bracketQS(r)
		cond, ok := flt["api_key"]
		if !ok {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"api_key required"}`))
			return
		}
		if mongoish(map[string]string{"api_key": secret}, map[string]any{"api_key": cond}) {
			// Says nothing about the value itself. That is what blind means.
			_, _ = w.Write([]byte(`{"found":true,"plan":"enterprise"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"found":false}`))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func extract(t *testing.T, target string, params map[string]string) action.Result {
	t.Helper()
	res, err := NewExtract().Execute(context.Background(), action.Action{
		ID: "x1", Target: target, Params: params,
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	return res
}

// THE CAPABILITY. The secret is chosen here, in the test, and appears nowhere in
// the package. A hardcoded value would make this test pass without the
// extraction working at all, which is the exact failure mode this repo has been
// burned by.
func TestBlindRegexExtractionRecoversTheWholeValue(t *testing.T) {
	const secret = "k4w9zq"
	var reqs int
	srv := blindOracle(t, secret, &reqs)

	res := extract(t, srv.URL+"/keys?api_key=unknown", map[string]string{"param": "api_key"})
	if len(res.Findings) != 1 {
		t.Fatalf("want exactly one finding, got %d: %+v (output %q)",
			len(res.Findings), res.Findings, res.Output)
	}
	f := res.Findings[0]
	if !strings.Contains(f.Evidence, secret) {
		t.Fatalf("the recovered value must be quoted in the evidence; got:\n%s", f.Evidence)
	}
	if strings.Contains(strings.ToUpper(f.Title), "PREFIX") {
		t.Errorf("the value is complete and both confirmations pass, so it must not be reported "+
			"as a prefix: %q", f.Title)
	}
	if !f.Validated {
		t.Error("a value recovered from the target and confirmed twice is direct observation")
	}
	if f.Param != "api_key" {
		t.Errorf("finding should name the field it extracted through, got %q", f.Param)
	}
	// The oracle verification must be shown, because it is what makes every
	// later request's reading meaningful.
	for _, want := range []string{"oracle TRUE", "oracle FALSE", "requests spent"} {
		if !strings.Contains(f.Evidence, want) {
			t.Errorf("evidence does not show %q:\n%s", want, f.Evidence)
		}
	}
	// A complete value is a recovered secret and must reach the credential store;
	// the engine replays and reports from there.
	if len(res.Credentials) != 1 || res.Credentials[0].Secret != secret {
		t.Errorf("a confirmed complete value must be emitted as a credential; got %+v", res.Credentials)
	}
	if reqs > extractBudget {
		t.Errorf("the default budget is %d and %d requests were sent", extractBudget, reqs)
	}
	t.Logf("recovered %q in %d requests (default budget %d)", secret, reqs, extractBudget)
}

// The request budget is the whole difference between a probe and an attack on a
// client's database. It is checked before EVERY request, and running out ends
// the extraction with an honest partial result rather than a claim.
func TestBudgetExhaustionReportsAPrefixAndNeverAFullValue(t *testing.T) {
	const secret = "zzzzzz" // last in the alphabet: maximally expensive
	var reqs int
	srv := blindOracle(t, secret, &reqs)

	res := extract(t, srv.URL+"/keys?api_key=unknown",
		map[string]string{"param": "api_key", "max_requests": "60"})
	if reqs > 60 {
		t.Fatalf("budget was 60, %d requests were sent", reqs)
	}
	if len(res.Findings) != 1 {
		t.Fatalf("a partial extraction is still a finding about the target: %+v", res.Findings)
	}
	f := res.Findings[0]
	if !strings.Contains(strings.ToUpper(f.Title), "PREFIX") {
		t.Errorf("an unconfirmed value must be reported as a prefix, got %q", f.Title)
	}
	if !strings.Contains(f.Description, "budget") {
		t.Errorf("the description must say WHY it is incomplete:\n%s", f.Description)
	}
	if len(res.Credentials) != 0 {
		t.Errorf("a partial secret authenticates nowhere and must not enter the credential "+
			"store: %+v", res.Credentials)
	}
}

// No boolean oracle, no extraction. The tool must say so rather than guess, and
// it must not emit a finding — "there was no channel here" is a statement about
// the invocation.
func TestNoOracleMeansNothingToTest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"found":false}`)) // identical for every predicate
	}))
	defer srv.Close()

	res := extract(t, srv.URL+"/keys?api_key=unknown", map[string]string{"param": "api_key"})
	if len(res.Findings) != 0 {
		t.Fatalf("no differential between match-everything and match-nothing means no oracle: %+v",
			res.Findings)
	}
	if !res.Success {
		t.Error("the tool ran and reported correctly; that is success")
	}
	if !strings.Contains(res.Output, "no boolean oracle") {
		t.Errorf("the status must name the reason, got %q", res.Output)
	}
	if strings.Contains(strings.ToLower(res.Output), "timing") &&
		!strings.Contains(res.Output, "no timing fallback") {
		t.Error("there must be no timing fallback")
	}
}

// Without a field there is nothing to extract through, and guessing one would
// mean firing hundreds of requests at a parameter nobody named.
func TestMissingParamIsNothingToTest(t *testing.T) {
	res := extract(t, "http://127.0.0.1:1/keys", nil)
	if len(res.Findings) != 0 {
		t.Fatalf("no field, no finding: %+v", res.Findings)
	}
	if !strings.Contains(res.Output, "params.param") {
		t.Errorf("the status should say what to supply, got %q", res.Output)
	}
}

// An alphabet that does not cover the value yields a confirmed prefix and says
// why — not a full value and not silence.
func TestAlphabetTooNarrowReportsAPrefix(t *testing.T) {
	srv := blindOracle(t, "ab7cd", nil)
	res := extract(t, srv.URL+"/keys?api_key=unknown",
		map[string]string{"param": "api_key", "alphabet": "abcd"})
	if len(res.Findings) != 1 {
		t.Fatalf("want one finding, got %+v", res.Findings)
	}
	f := res.Findings[0]
	if !strings.Contains(f.Evidence, "recovered value: ab\n") {
		t.Errorf("only the covered prefix may be claimed; evidence:\n%s", f.Evidence)
	}
	if !strings.Contains(f.Description, "outside params.alphabet") {
		t.Errorf("the reason must be stated:\n%s", f.Description)
	}
	if len(res.Credentials) != 0 {
		t.Errorf("a prefix is not a credential: %+v", res.Credentials)
	}
}

// THE SAFETY CONTRACT. Extraction is CategoryExploit at RiskHigh and
// unconditionally approval-gated. These three are what stop a data-exfiltration
// loop from being dispatched like a scan, so they are asserted, not documented.
func TestExtractionIsGatedAsExploitation(t *testing.T) {
	tl := NewExtract()
	if tl.Category() != action.CategoryExploit {
		t.Errorf("extracting stored data is exploitation; got %v", tl.Category())
	}
	if tl.MaxRisk() != action.RiskHigh {
		t.Errorf("a per-character extraction loop against a live store is high risk; got %v",
			tl.MaxRisk())
	}
	for _, params := range []map[string]string{
		nil, {}, {"param": "api_key"}, {"param": "api_key", "max_requests": "1"},
	} {
		if !tl.NeedsApproval(params) {
			t.Errorf("NeedsApproval must be true for EVERY parameter set; there is no shape of "+
				"stealing a stored value that is safe unattended. params=%v", params)
		}
	}
	// And it must actually satisfy the interface the guard looks for.
	var _ interface{ NeedsApproval(map[string]string) bool } = tl
}

// The hard cap exists so that an operator cannot turn a bounded probe into an
// unbounded one by passing a large number.
func TestRequestBudgetCapCannotBeRaisedPastTheHardLimit(t *testing.T) {
	var reqs int
	srv := blindOracle(t, "zzzzzzzzzzzzzzzzzzzzzzzz", &reqs)
	res := extract(t, srv.URL+"/keys?api_key=unknown", map[string]string{
		"param": "api_key", "max_requests": strconv.Itoa(extractBudgetMax * 100),
	})
	if reqs > extractBudgetMax {
		t.Fatalf("the hard cap is %d and %d requests were sent", extractBudgetMax, reqs)
	}
	if !strings.Contains(res.Output, "budget") {
		t.Errorf("the budget should be reported: %q", res.Output)
	}
}

// JSON-body extraction is the same method through the other encoding.
func TestExtractionWorksThroughAJSONBody(t *testing.T) {
	const secret = "7pq2"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		flt := readJSON(r)
		cond, ok := flt["api_key"]
		if !ok {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if m, ok := cond.(map[string]any); ok {
			if pat, ok := m["$regex"].(string); ok {
				if re, err := regexp.Compile(pat); err == nil && re.MatchString(secret) {
					_, _ = w.Write([]byte(`{"found":true}`))
					return
				}
			}
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"found":false}`))
	}))
	defer srv.Close()

	res := extract(t, srv.URL+"/keys", map[string]string{"param": "api_key", "mode": modeJSON})
	if len(res.Findings) != 1 || !strings.Contains(res.Findings[0].Evidence, secret) {
		t.Fatalf("JSON-body extraction failed: %+v (%q)", res.Findings, res.Output)
	}
	if res.Findings[0].Severity != state.SeverityCritical {
		t.Errorf("reading arbitrary stored values is critical; got %v", res.Findings[0].Severity)
	}
}
