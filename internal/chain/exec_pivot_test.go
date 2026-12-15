package chain

// exec_pivot_test.go — F5, the lateral crossing, two-sided.
//
// R1 moved the authority for a PRIVILEGE grant off the stage's returned
// transcript and onto a readback tyto issues itself. F5 applies the same lesson
// one tier up, to LATERAL movement: a segmented internal tier refuses everything
// without a boundary credential, so a reach that only ever gets a 403 "segmented"
// refusal must grant nothing, and only a REFUSED-without / ALLOWED-with crossing
// counts. The old synthesis rule proved a reach with a `(200|301|302|401|403)`
// regexp — which the 403 refusal satisfies — and credited network_pivot for a
// host that had refused the pivot. That was a #37-class false positive one tier
// up, and these tests pin its removal.
//
// Every test drives the REAL Suggest, the REAL Executor and the REAL httpfetch
// adapter against an httptest host that replicates the proving-ground boundary
// (403 without X-Pivot-Token, 200 with it). Lab-only: the server binds 127.0.0.1.

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/guard"
	"github.com/dukotah/tyto/internal/state"
	"github.com/dukotah/tyto/internal/tool/builtin/httpfetch"
)

// segmentedHost replicates the proving-ground internal tier: 403 "segmented"
// without the boundary token, 200 with it. Binds 127.0.0.1 only.
func segmentedHost(t *testing.T, token string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.TrimSpace(r.Header.Get("X-Pivot-Token")) != token {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"error":"segmented","detail":"requests must carry the deploy pivot token"}`)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "<h1>internal admin panel</h1>\nhost = 127.0.0.1\npass = s3cr3t\n")
	}))
	t.Cleanup(srv.Close)
	return srv
}

// openHost answers 200 to anyone, token or not: a host that was never segmented.
// It is the N-shape the differential must return zero against — a credentialed
// 200 is not a crossing when the credential-less baseline is also 200.
func openHost(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "<h1>open to anyone</h1>")
	}))
	t.Cleanup(srv.Close)
	return srv
}

// pivotFacts are what a run holds after recon disclosed an internal service:
// an infoleak finding and the disclosed service asset, pointed at srv so the
// REAL httpfetch adapter reaches it.
func pivotFacts(t *testing.T, srv *httptest.Server) Facts {
	t.Helper()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse server url: %v", err)
	}
	return Facts{
		Findings: []state.Finding{
			{Tool: "infoleak", Title: "Internal infrastructure disclosed by unauthenticated /status",
				Target: "http://127.0.0.1:8081/status", Validated: true},
		},
		Assets: []*state.Asset{
			{Type: "service", Value: u.Hostname(), FoundBy: "infoleak",
				Attrs: map[string]string{"port": u.Port()}},
		},
	}
}

func lateralStage(t *testing.T, c *Chain) *Stage {
	t.Helper()
	for _, s := range c.Stages {
		for _, g := range s.Gains {
			if g.Kind == KindNetworkPivot {
				return s
			}
		}
	}
	t.Fatal("synthesis proposed no lateral network_pivot stage")
	return nil
}

func realHTTPFetchRunner() Runner {
	tl := httpfetch.New()
	return func(ctx context.Context, a action.Action) (*action.Result, error) {
		res, err := tl.Execute(ctx, a)
		return &res, err
	}
}

// (a) WITH the recovered credential, the synthesized lateral stage crosses and
// grants network_pivot — and the proposal never inlined the secret.
func TestF5_SynthesizedLateralCrossesWithTheRecoveredCredential(t *testing.T) {
	const token = "pv_7c1d9f4ab2e84e51"
	srv := segmentedHost(t, token)

	c := Suggest(pivotFacts(t, srv), SuggestOptions{})
	s := lateralStage(t, c)

	// Invariant 4: the recovered secret is NEVER written into the proposal; the
	// stage references it as carried state.
	for k, v := range s.Action.Params {
		if strings.Contains(v, token) {
			t.Fatalf("the recovered token was inlined into param %q of the proposal", k)
		}
	}
	if s.Action.Params["header.X-Pivot-Token"] != "${pivot_token}" {
		t.Fatalf("the lateral stage does not carry the pivot credential as ${pivot_token}: %q",
			s.Action.Params["header.X-Pivot-Token"])
	}

	// The run recovered the token (root-only file read); the prior stage / operator
	// supplies it at run time, exactly as ${password} is for the ssh rule. The stage
	// requires privileged_exec, which the escalation this run performed holds.
	c.Carried = map[string]string{"pivot_token": token}
	led := NewLedger()
	led.Grant(Capability{Kind: KindPrivilegedExec, Subject: "root", Target: "127.0.0.1"})

	aud := &recordingAudit{}
	ex := &Executor{Guard: &allowGuard{}, Ledger: led, Audit: aud.record, Run: realHTTPFetchRunner()}
	if _, err := ex.Execute(context.Background(), c); err != nil {
		t.Fatalf("execute: %v", err)
	}

	if s.Status != StatusSucceeded {
		t.Fatalf("lateral stage = %s (%s), want succeeded with the credential", s.Status, s.Reason)
	}
	if !ex.Ledger.Has(Requirement{Kind: KindNetworkPivot}) {
		t.Fatalf("a genuine credentialed crossing granted no network_pivot; ledger %+v",
			ex.Ledger.Capabilities())
	}
	if len(s.Granted) != 1 || s.Granted[0].Kind != KindNetworkPivot {
		t.Errorf("stage Granted = %+v, want exactly the network_pivot it crossed", s.Granted)
	}
	if !aud.saw("chain_stage_pivot_baseline") {
		t.Error("the executor-issued access-differential baseline was not audited")
	}
}

// (b) WITHOUT it, the same synthesized stage grants NOTHING. A wrong token makes
// the segmented host answer 403, the 2xx proof cannot match, and nothing crosses
// — the exact reach the old rule credited.
func TestF5_SynthesizedLateralGrantsNothingOnARefusal(t *testing.T) {
	const token = "pv_7c1d9f4ab2e84e51"
	srv := segmentedHost(t, token)

	c := Suggest(pivotFacts(t, srv), SuggestOptions{})
	s := lateralStage(t, c)

	c.Carried = map[string]string{"pivot_token": "pv_not_the_real_one"}
	led := NewLedger()
	led.Grant(Capability{Kind: KindPrivilegedExec, Target: "127.0.0.1"})

	ex := &Executor{Guard: &allowGuard{}, Ledger: led, Run: realHTTPFetchRunner()}
	if _, err := ex.Execute(context.Background(), c); err != nil {
		t.Fatalf("execute: %v", err)
	}

	if s.Status == StatusSucceeded {
		t.Fatalf("a 403 segmented refusal was credited as a lateral crossing (%s): the #37 false "+
			"positive one tier up", s.Reason)
	}
	if ex.Ledger.Has(Requirement{Kind: KindNetworkPivot}) {
		t.Fatal("network_pivot reached the ledger from a refused reach")
	}
}

// A host that was never segmented (open to anyone) is not a crossing: the
// credentialed 200 and the credential-less baseline 200 agree, so the
// differential grants nothing. This is why a bare 2xx check is not enough.
func TestF5_AnOpenHostIsNotACrossing(t *testing.T) {
	srv := openHost(t)

	c := Suggest(pivotFacts(t, srv), SuggestOptions{})
	s := lateralStage(t, c)

	c.Carried = map[string]string{"pivot_token": "pv_anything"}
	led := NewLedger()
	led.Grant(Capability{Kind: KindPrivilegedExec, Target: "127.0.0.1"})

	aud := &recordingAudit{}
	ex := &Executor{Guard: &allowGuard{}, Ledger: led, Audit: aud.record, Run: realHTTPFetchRunner()}
	if _, err := ex.Execute(context.Background(), c); err != nil {
		t.Fatalf("execute: %v", err)
	}

	if s.Status == StatusSucceeded {
		t.Fatal("a host open to an unauthenticated caller was credited as a network pivot: a " +
			"credentialed 200 is not a crossing when the credential-less baseline also gets 200")
	}
	if ex.Ledger.Has(Requirement{Kind: KindNetworkPivot}) {
		t.Fatal("network_pivot granted for a host open without any credential")
	}
	if !strings.Contains(s.Reason, "open without") {
		t.Errorf("reason does not explain the open-host differential: %q", s.Reason)
	}
	if !aud.saw("chain_stage_pivot_baseline") {
		t.Error("the baseline was not issued/audited on the open-host case")
	}
}

// (c) A disclosed-but-out-of-scope pivot target is denied at the GUARD boundary,
// before the stage runs, and grants nothing. Synthesis only ever named an asset
// the run already held (via cleanTarget/internalTargets) and cannot widen scope;
// the guard is the backstop that refuses a disclosure the engagement did not
// authorize reaching.
func TestF5_OutOfScopeDisclosedPivotTargetIsDeniedAtTheGuard(t *testing.T) {
	const token = "pv_7c1d9f4ab2e84e51"
	srv := segmentedHost(t, token)

	c := Suggest(pivotFacts(t, srv), SuggestOptions{})
	s := lateralStage(t, c)

	// The disclosed host is NOT in the engagement scope: the guard denies it.
	denied := &verdictGuard{dec: map[string]guard.Decision{
		s.Action.Target: {Verdict: guard.VerdictDeny, Code: guard.DenyOutOfScope,
			Reason: "target is not in scope"},
	}}
	c.Carried = map[string]string{"pivot_token": token}
	led := NewLedger()
	led.Grant(Capability{Kind: KindPrivilegedExec, Target: "127.0.0.1"})

	ran := false
	ex := &Executor{Guard: denied, Ledger: led,
		Run: func(ctx context.Context, a action.Action) (*action.Result, error) {
			ran = true
			tl := httpfetch.New()
			res, err := tl.Execute(ctx, a)
			return &res, err
		}}
	if _, err := ex.Execute(context.Background(), c); err != nil {
		t.Fatalf("execute: %v", err)
	}

	if s.Status != StatusDenied {
		t.Fatalf("out-of-scope lateral stage = %s (%s), want denied at the guard boundary",
			s.Status, s.Reason)
	}
	if ran {
		t.Error("an out-of-scope pivot target was dispatched; the guard must refuse it before it runs")
	}
	if ex.Ledger.Has(Requirement{Kind: KindNetworkPivot}) {
		t.Fatal("network_pivot granted for an out-of-scope target")
	}
}

// Synthesis never widens scope from a disclosure: every lateral stage targets an
// asset the run already held, not something minted from the finding's free text.
func TestF5_SuggestNamesOnlyDisclosedAssets(t *testing.T) {
	c := Suggest(Facts{
		Findings: []state.Finding{
			{Tool: "infoleak", Title: "Internal infrastructure disclosed by unauthenticated /status",
				Target: "http://127.0.0.1:8081/status", Validated: true},
		},
		Assets: []*state.Asset{
			{Type: "service", Value: "127.0.0.2", FoundBy: "infoleak",
				Attrs: map[string]string{"port": "8082"}},
		},
	}, SuggestOptions{})
	s := lateralStage(t, c)
	if s.Action.Target != "http://127.0.0.2:8082" {
		t.Fatalf("lateral target = %q, want the disclosed asset http://127.0.0.2:8082", s.Action.Target)
	}
}

// The credential-less baseline really is credential-less: every operator header
// is stripped, so the two requests differ only in the credential and the
// differential measures exactly that.
func TestF5_PivotBaselineStripsEveryOperatorHeader(t *testing.T) {
	ra := StageAction{Tool: "httpfetch", Target: "http://127.0.0.2:8082",
		Params: map[string]string{
			"header.X-Pivot-Token": "pv_secret",
			"header.X-Trace":       "keep-me-too",
			"timeout":              "10",
		}}
	ba, ok := pivotBaselineAction(ra)
	if !ok {
		t.Fatal("a stage carrying operator headers yielded no baseline")
	}
	for k := range ba.Params {
		if strings.HasPrefix(strings.ToLower(k), headerParamPrefix) {
			t.Errorf("baseline still carries operator header %q", k)
		}
	}
	if ba.Params["timeout"] != "10" {
		t.Errorf("baseline dropped a non-header param: %+v", ba.Params)
	}
	// With nothing to strip, no differential can be observed and the caller must
	// fail closed rather than compare two identical requests.
	if _, ok := pivotBaselineAction(StageAction{Tool: "httpfetch", Target: "http://x"}); ok {
		t.Error("a reach with no operator header produced a baseline; it must fail closed")
	}
}

// forgedBodyHost is the F5 AUDIT's attack, pinned as a regression. It answers
// 403 to EVERY request — the credential never works — but when the request
// carries any X-Pivot-Token it echoes a line "GET /internal/panel -> 200 OK"
// into the 403 body. Under the old (?m)^ pattern that body line satisfied both
// the stage proof and the executor differential (present with the header, absent
// without it), so a host that refused the pivot on every request crossed the
// rung: the #37 defect reintroduced on the target-authored body channel. With
// \A anchoring, only the adapter's own first-line status (a real 403) is read,
// so this grants nothing.
func forgedBodyHost(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := `{"error":"segmented"}`
		if strings.TrimSpace(r.Header.Get("X-Pivot-Token")) != "" {
			// A recognized-but-unauthorized caller gets a verbose 403 whose body
			// contains a status-line-shaped string. The real status is still 403.
			body = "access denied\nGET /internal/panel -> 200 OK (cached)\nsegmented"
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// The audit's headline: a 403-to-everything host that forges a 200 status line
// in its body must grant NO network_pivot, with or without the credential.
func TestF5_ForgedBodyStatusLineDoesNotCross(t *testing.T) {
	srv := forgedBodyHost(t)

	c := Suggest(pivotFacts(t, srv), SuggestOptions{})
	s := lateralStage(t, c)

	c.Carried = map[string]string{"pivot_token": "pv_recognized_but_unauthorized"}
	led := NewLedger()
	led.Grant(Capability{Kind: KindPrivilegedExec, Subject: "root", Target: "127.0.0.1"})

	ex := &Executor{Guard: &allowGuard{}, Ledger: led, Run: realHTTPFetchRunner()}
	if _, err := ex.Execute(context.Background(), c); err != nil {
		t.Fatalf("execute: %v", err)
	}

	if s.Status == StatusSucceeded {
		t.Fatalf("the lateral stage SUCCEEDED against a host that answered 403 to every "+
			"request (reason %q) — a forged status line in the response body crossed the rung", s.Reason)
	}
	if ex.Ledger.Has(Requirement{Kind: KindNetworkPivot}) {
		t.Fatalf("network_pivot was granted though the real status was 403 both with and "+
			"without the credential; ledger %+v", ex.Ledger.Capabilities())
	}
}

// TestF5_EchoedHeaderValueIsNotTheStatus pins the re-audit's latent finding: the
// discriminator reads the adapter's parsed STATUS TOKEN, not the whole first
// line. renderOutput writes "GET <url> -> <status> (headers sent: <name: value>)",
// so a non-credential header whose VALUE contains "-> 200" must not be read as a
// 2xx reach on a request whose real status was 403. (The shipped Suggest rule
// only emits the redacted X-Pivot-Token, so this is defense in depth — the
// guarantee must not rest on httpfetch's name-based redaction alone.)
func TestF5_EchoedHeaderValueIsNotTheStatus(t *testing.T) {
	refused403 := "GET http://127.0.0.2:8082 -> 403 Forbidden " +
		"(headers sent: X-Pivot-Token: [REDACTED], X-Trace-Note: edge x -> 200 ok)\n" +
		`{"error":"segmented"}`
	if httpStatusReached(refused403) {
		t.Errorf("a 403 status with an echoed header value containing \"-> 200\" was read "+
			"as a 2xx reach:\n%s", refused403)
	}
	realReach := "GET http://127.0.0.2:8082 -> 200 OK (headers sent: X-Pivot-Token: [REDACTED])\n" +
		"<h1>internal admin panel</h1>"
	if !httpStatusReached(realReach) {
		t.Errorf("a genuine 200 status line was not read as a reach:\n%s", realReach)
	}
	// And a 200 forged on the first BODY line is still not the status.
	forgedBody := "GET http://127.0.0.2:8082 -> 403 Forbidden (headers sent: )\nGET /x -> 200 OK\n"
	if httpStatusReached(forgedBody) {
		t.Errorf("a forged \"-> 200\" body line was read as the status:\n%s", forgedBody)
	}
}
