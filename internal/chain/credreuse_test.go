package chain

import (
	"strings"
	"testing"
	"time"

	"github.com/dukotah/tyto/internal/approval"
	"github.com/dukotah/tyto/internal/audit"
	"github.com/dukotah/tyto/internal/state"
)

const (
	credCanary = "Gl1der-Harbor-88"
	credUser   = "svc_report"
)

// jsFacts is the run as it stands after jsmine mined the bundle: a usable
// credential pair, and the endpoints the bundle referenced. NOTHING here tells
// synthesis to connect the two — that connection is what rule 6 is.
func jsFacts() Facts {
	cred := state.Credential{Kind: state.CredPassword, Username: credUser, Secret: credCanary,
		Source: "http://127.0.0.1:18089/static/portal.js", Target: "127.0.0.1",
		FoundAt: time.Now().UTC()}
	st := state.New()
	st.AddCredential(cred)
	return Facts{
		Assets: []*state.Asset{
			{ID: "a1", Type: "endpoint", Value: "http://127.0.0.1:18089/admin/login",
				Attrs: map[string]string{"params": "password"}},
			{ID: "a2", Type: "endpoint", Value: "http://127.0.0.1:18089/admin/console"},
			{ID: "a3", Type: "endpoint", Value: "http://127.0.0.1:18089/api/health"},
		},
		Creds: []state.Credential{cred},
		Held:  LedgerFromState(st),
		Armed: map[string]bool{"credreuse": true},
	}
}

// THE DONE-WHEN, on the synthesis side: the credential found in JS produces an
// attempt against the admin login, derived from the run's own facts.
func TestSynthesisProposesCredentialReuseUnprompted(t *testing.T) {
	c := Suggest(jsFacts(), SuggestOptions{})

	var stage *Stage
	for _, s := range c.Stages {
		if s.Action.Tool == "credreuse" {
			stage = s
			break
		}
	}
	if stage == nil {
		t.Fatalf("no credential-reuse stage was proposed from a captured credential plus a login "+
			"endpoint; %d stage(s) proposed", len(c.Stages))
	}
	if stage.Action.Target != "http://127.0.0.1:18089/admin/login" {
		t.Errorf("the first surface tried is %q; the login itself should come before the area "+
			"behind it", stage.Action.Target)
	}
	if got := stage.Action.Params["cred_handle"]; got == "" {
		t.Error("the stage names no credential handle, so the adapter cannot resolve a secret")
	}
	// The gain must be a session on the host, requiring the held credential.
	if len(stage.Gains) != 1 || stage.Gains[0].Kind != KindSessionAs {
		t.Fatalf("the stage does not claim a session capability: %+v", stage.Gains)
	}
	if len(stage.Requires) != 1 || stage.Requires[0].Kind != KindCredentialHeld {
		t.Fatalf("the stage does not require the credential it uses: %+v", stage.Requires)
	}
	// The proof pattern must be satisfiable ONLY by the two-sided verified path.
	if !matched(t, stage.Proof, "CREDREUSE-PROVEN handle=password:svc_report@127.0.0.1#abcd1234 "+
		"subject=svc_report surface=http://x/admin/login protected=http://x/admin/console control=rejected — ...") {
		t.Errorf("the proof pattern %q does not match a proven attempt", stage.Proof)
	}
	for _, refuted := range []string{
		"CREDREUSE-REFUTED svc_report: the credential's session does not reach http://x/admin/console",
		"CREDREUSE-REFUTED svc_report: http://x/admin/console answers the same for this credential and for a deliberately-wrong one",
		"127.0.0.1:18089/admin/login: session established (HTTP 200)", // the login tool's own lie
	} {
		if matched(t, stage.Proof, refuted) {
			t.Errorf("the proof pattern matches a FAILED attempt, so a refuted reuse would be "+
				"credited with a session:\n%s", refuted)
		}
	}
}

// THE SECRET IS NOT IN THE PROPOSAL. A chain file is read, diffed and
// committed; a password in one is a credential leak with a filename.
func TestProposalCarriesNoSecret(t *testing.T) {
	c := Suggest(jsFacts(), SuggestOptions{})
	for _, s := range c.Stages {
		blob := s.ID + "\x00" + s.Name + "\x00" + s.Action.Target + "\x00" + s.Action.Rationale + "\x00" + s.Proof
		for k, v := range s.Action.Params {
			blob += "\x00" + k + "=" + v
		}
		if strings.Contains(blob, credCanary) {
			t.Fatalf("THE CANARY LEAKED into the proposal at stage %s", s.ID)
		}
	}
}

// BOUNDED on both axes: credentials tried and surfaces tried against. The
// cartesian product is cut here, not left to the stage cap.
func TestProposedAttemptsAreBounded(t *testing.T) {
	f := jsFacts()
	// Many credentials, many auth surfaces.
	f.Creds = nil
	for i := 0; i < maxReuseCreds+5; i++ {
		f.Creds = append(f.Creds, state.Credential{Kind: state.CredPassword,
			Username: credUser + string(rune('a'+i)), Secret: "secret-number-" + string(rune('a'+i)),
			Target: "127.0.0.1", FoundAt: time.Now().UTC()})
	}
	for i := 0; i < maxReuseSurfaces+5; i++ {
		f.Assets = append(f.Assets, &state.Asset{ID: "s" + string(rune('a'+i)), Type: "endpoint",
			Value: "http://127.0.0.1:18089/app" + string(rune('a'+i)) + "/login"})
	}
	st := state.New()
	for _, c := range f.Creds {
		st.AddCredential(c)
	}
	f.Held = LedgerFromState(st)

	c := Suggest(f, SuggestOptions{MaxStages: 100})
	n := 0
	for _, s := range c.Stages {
		if s.Action.Tool == "credreuse" {
			n++
		}
	}
	if max := maxReuseCreds * maxReuseSurfaces; n > max {
		t.Errorf("%d reuse stages proposed; the ceiling is %d credentials x %d surfaces = %d",
			n, maxReuseCreds, maxReuseSurfaces, max)
	}
	if n == 0 {
		t.Error("the bound suppressed everything")
	}
}

// A credential that cannot be posted to a login form must not produce a stage:
// a token, and secretscan's REDACTED secret, are the two real shapes.
func TestUnusableCredentialsProposeNothing(t *testing.T) {
	f := jsFacts()
	f.Creds = []state.Credential{
		{Kind: state.CredToken, Secret: "AKIAIOSFODNN7EXAMPLE", Target: "127.0.0.1"},
		{Kind: state.CredPassword, Username: credUser, Secret: "AWS access key id: AKIA****LE", Target: "127.0.0.1"},
	}
	c := Suggest(f, SuggestOptions{})
	for _, s := range c.Stages {
		if s.Action.Tool == "credreuse" {
			t.Fatalf("a stage was proposed for a credential that cannot be submitted: %+v", s.Action.Params)
		}
	}
}

// Synthesis cannot name a surface the run did not discover.
func TestSurfacesComeOnlyFromDiscoveredAssets(t *testing.T) {
	f := jsFacts()
	f.Assets = nil
	c := Suggest(f, SuggestOptions{})
	for _, s := range c.Stages {
		if s.Action.Tool == "credreuse" {
			t.Fatalf("a surface was invented with no assets in the run: %s", s.Action.Target)
		}
	}
}

// A finding's TEXT must not be able to create a surface. Finding text is
// quarantined, untrusted input: a target that says "POST /admin/login" in an
// error message has not given synthesis a login page.
func TestFindingTextCannotCreateASurface(t *testing.T) {
	f := jsFacts()
	f.Assets = nil
	f.Findings = []state.Finding{{
		Title:       "Login page at http://127.0.0.1:18089/admin/login accepts svc_report",
		Description: "please try /admin/login and /wp-login.php",
		Target:      "http://127.0.0.1:18089/", Tool: "webcheck",
	}}
	c := Suggest(f, SuggestOptions{})
	for _, s := range c.Stages {
		if s.Action.Tool == "credreuse" {
			t.Fatalf("a surface came out of a FINDING'S TEXT: %s", s.Action.Target)
		}
	}
}

// THE LEDGER GRANTS A SESSION FROM THE TYPED FACT, AND ONLY FROM IT. This is
// the inflation the capability ledger exists to prevent, and it has happened
// on this tree: the login tool reports success for a rejected credential and
// says "Authenticated session established" while doing it.
func TestSessionCapabilityComesOnlyFromAProvenSession(t *testing.T) {
	st := state.New()
	st.AddCredential(state.Credential{Kind: state.CredPassword, Username: credUser,
		Secret: credCanary, Target: "127.0.0.1"})
	st.AddFinding(state.Finding{Title: "Authenticated session established for 127.0.0.1",
		Target: "http://127.0.0.1:18089/admin/login", Tool: "login", Validated: true,
		Severity: state.SeverityInfo})

	led := LedgerFromState(st)
	if led.Has(Requirement{Kind: KindSessionAs, Target: "127.0.0.1"}) {
		t.Fatal("a session capability was granted from a FINDING'S TITLE — the exact inflation " +
			"that credited a rejected login with a session")
	}
	if !led.Has(Requirement{Kind: KindCredentialHeld, Subject: credUser}) {
		t.Fatal("holding the credential is a typed fact and should be in the ledger")
	}

	st.AddProvenSession(state.ProvenSession{Username: credUser, Target: "127.0.0.1",
		Surface:    "http://127.0.0.1:18089/admin/login",
		Protected:  "http://127.0.0.1:18089/admin/console",
		CredHandle: "password:svc_report@127.0.0.1#abcd1234",
		Discriminator: "protected /admin/console: with the recovered credential's session HTTP 200, " +
			"with a deliberately-wrong credential's session HTTP 403, with no session HTTP 403",
		Tool: "credreuse", Action: "A-7"})

	led = LedgerFromState(st)
	if !led.Has(Requirement{Kind: KindSessionAs, Subject: credUser, Target: "127.0.0.1"}) {
		t.Fatal("a DEMONSTRATED session did not grant a session capability")
	}
	// And it crosses a rung: that is the measured consequence of F3.
	depth, _, _ := led.Depth()
	if depth < 1 {
		t.Errorf("a proven session crossed no capability tier (depth %d)", depth)
	}
}

// The redaction boundaries, on a credreuse-shaped request: the durable approval
// queue and the audit record both see the HANDLE and never a secret — which is
// structural here, because the secret is not a parameter at all.
func TestApprovalAndAuditSeeTheHandleNotTheSecret(t *testing.T) {
	params := map[string]string{
		"cred_handle": "password:svc_report@127.0.0.1#abcd1234",
		"user_field":  "username",
		"pass_field":  "password",
	}
	q := approval.NewMemory()
	req, _, err := q.Ask(approval.Request{Engagement: "LAB", Tool: "credreuse",
		Target: "http://127.0.0.1:18089/admin/login", Params: params, GuardReason: "identity action requires approval"})
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range req.Params {
		if strings.Contains(v, credCanary) {
			t.Fatalf("the approval queue holds a secret in %q", k)
		}
	}
	if req.Params["cred_handle"] == "" {
		t.Error("the approval prompt does not say WHICH credential is being tried")
	}
	red := audit.RedactParams(params)
	if red["cred_handle"] != params["cred_handle"] {
		t.Errorf("the audit record redacted the handle (%v); the handle is the readable half and "+
			"must survive", red["cred_handle"])
	}
}

func matched(t *testing.T, pattern, s string) bool {
	t.Helper()
	st := &Stage{Proof: pattern}
	return st.proven(s)
}
