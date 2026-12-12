package jsmine

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/state"
)

// The bundle under test is the lab's bundle: one real credential pair and five
// credential-SHAPED decoys. Keeping them in one blob is the point — a miner that
// passes on the real pair and fails on a decoy has a false positive, and
// docs/PRECISION.md treats that as worse than a miss.
const bundle = `// Harbor portal bundle
const API_BASE = "/api";
const SERVICE_ACCOUNT = {
  username: "svc_report",
  password: "Gl1der-Harbor-88",
};
const PASSWORD_FIELD = "password";
const envCfg = { user: "deploy", password: process.env.PORTAL_PASSWORD };
const tplCfg = { username: "tenant", password: "${pw}" };
// example: { username: "admin", password: "changeme" }
const emptyCfg = { user: "admin", password: "" };
const rules = { username: "any", passwordPattern: "^[a-z]{8,}$" };
`

func TestMinesTheRealPairAndNoneOfTheDecoys(t *testing.T) {
	got := mineCredPairs(bundle)
	if len(got) != 1 {
		var names []string
		for _, g := range got {
			names = append(names, g.User+"/"+g.Secret)
		}
		t.Fatalf("want exactly the one real pair, got %d: %v", len(got), names)
	}
	if got[0].User != "svc_report" || got[0].Secret != "Gl1der-Harbor-88" {
		t.Fatalf("mined %q/%q, want svc_report/Gl1der-Harbor-88", got[0].User, got[0].Secret)
	}
}

// Each decoy on its own, so a failure names the shape that broke.
func TestDecoysAreRefusedIndividually(t *testing.T) {
	for name, js := range map[string]string{
		"a field name as the value":  `const PASSWORD_FIELD = "password"; const user = "admin";`,
		"an env reference":           `const cfg = { user: "deploy", password: process.env.PORTAL_PASSWORD };`,
		"a template placeholder":     `const cfg = { username: "tenant", password: "${pw}" };`,
		"a handlebars placeholder":   `const cfg = { username: "tenant", password: "{{ password }}" };`,
		"an angle-bracket mask":      `const cfg = { username: "tenant", password: "<your-password>" };`,
		"a placeholder value":        `const cfg = { username: "admin", password: "changeme" };`,
		"an empty value":             `const cfg = { user: "admin", password: "" };`,
		"a regexp validator":         `const rules = { username: "any", passwordPattern: "^[a-z]{8,}$" };`,
		"an asterisk mask":           `const cfg = { username: "admin", password: "********" };`,
		"a password with no user":    `const pw = "Gl1der-Harbor-88";`,
		"a user with no password":    `const username = "svc_report";`,
		"a username as a field name": `const cfg = { username: "username", password: "Gl1der-Harbor-88" };`,
		"a sentence in a comment":    `// set username: "the service account", password: "ask ops for it"`,
	} {
		if got := mineCredPairs(js); len(got) != 0 {
			t.Errorf("%s was captured as a credential (%q/%q)", name, got[0].User, got[0].Secret)
		}
	}
}

// A password too far from any username is not married to it: two unrelated
// constants a screen apart are not a credential.
func TestPairingIsBoundedByProximity(t *testing.T) {
	js := `const username = "svc_report";` + strings.Repeat("\n// filler filler filler", 40) +
		`const password = "Gl1der-Harbor-88";`
	if got := mineCredPairs(js); len(got) != 0 {
		t.Errorf("a username and a password %d bytes apart were paired", len(js))
	}
}

func TestBasicAuthLiteralIsRecovered(t *testing.T) {
	// base64("svc_report:Gl1der-Harbor-88")
	js := `const H = {Authorization: "Basic c3ZjX3JlcG9ydDpHbDFkZXItSGFyYm9yLTg4"};`
	got := mineCredPairs(js)
	if len(got) != 1 || got[0].User != "svc_report" || got[0].Secret != "Gl1der-Harbor-88" {
		t.Fatalf("basic-auth literal not recovered: %+v", got)
	}
}

func TestBasicAuthNoiseIsRefused(t *testing.T) {
	for name, js := range map[string]string{
		"not base64":        `const h = "Basic ++++++++++++++++";`,
		"no colon inside":   `const h = "Basic c3ZjcmVwb3J0bm9jb2xvbg==";`, // "svcreportnocolon"
		"binary inside":     `const h = "Basic AAECAwQFBgcICQoLDA0ODw==";`,
		"empty password":    `const h = "Basic c3ZjX3JlcG9ydDo=";`,     // "svc_report:"
		"placeholder value": `const h = "Basic YWRtaW46Y2hhbmdlbWU=";`, // "admin:changeme"
	} {
		if got := mineCredPairs(js); len(got) != 0 {
			t.Errorf("%s was captured as a credential (%q/%q)", name, got[0].User, got[0].Secret)
		}
	}
}

// END TO END, through Execute: the pair reaches the QUARANTINED credential store
// with its plaintext intact (that is what makes reuse possible), while the
// FINDING carries only a masked form (that is what keeps it out of a report).
func TestExecuteCapturesAUsableCredentialAndRedactsTheFinding(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/static/portal.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write([]byte(bundle))
		default:
			_, _ = w.Write([]byte(`<html><head><script src="/static/portal.js"></script></head><body>hi</body></html>`))
		}
	}))
	defer srv.Close()

	res, err := New().Execute(context.Background(), action.Action{
		ID: "A-1", Tool: "jsmine", Target: srv.URL})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}

	var cred *state.Credential
	for i := range res.Credentials {
		if res.Credentials[i].Kind == state.CredPassword && res.Credentials[i].Username == "svc_report" {
			cred = &res.Credentials[i]
		}
	}
	if cred == nil {
		t.Fatalf("no usable password credential was captured; credreuse would have nothing to try.\ncreds: %+v", res.Credentials)
	}
	if cred.Secret != "Gl1der-Harbor-88" {
		t.Fatalf("the captured secret is %q; a redacted or truncated secret cannot be posted to a "+
			"login form, which is the whole point of capturing it", cred.Secret)
	}
	if cred.Target == "" || strings.Contains(cred.Target, "/") {
		t.Errorf("credential Target is %q; it must be the HOST, which is what a reuse attempt and a "+
			"capability requirement match on", cred.Target)
	}

	var f *state.Finding
	for i := range res.Findings {
		if strings.Contains(res.Findings[i].Title, "Login credential hard-coded") {
			f = &res.Findings[i]
		}
	}
	if f == nil {
		t.Fatal("the capture produced no finding, so a report would never mention it")
	}
	blob := f.Title + "\x00" + f.Description + "\x00" + f.Evidence
	if strings.Contains(blob, "Gl1der-Harbor-88") {
		t.Error("THE CANARY LEAKED: the plaintext password is in the finding a client report renders")
	}
	if !strings.Contains(f.Evidence, "svc_report") {
		t.Error("the evidence does not name the account, which is the half an operator needs")
	}
	// The capture claims the literal, not the account's validity: proving that
	// is credreuse's job, two-sidedly.
	for _, bad := range []string{"valid", "works", "authenticates successfully"} {
		if strings.Contains(strings.ToLower(blob), bad) {
			t.Errorf("the capture claims %q about an account it never tried", bad)
		}
	}
}
