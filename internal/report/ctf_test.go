package report

import (
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/engagement"
	"github.com/dukotah/tyto/internal/state"
)

func ctfEngagement() *engagement.Engagement {
	return &engagement.Engagement{
		ID: "CTF-R-1", Client: "Test CTF", Mode: "ctf",
		Contest: &engagement.Contest{
			Event: "Test CTF 2026", RulesURL: "https://example.invalid/rules",
			AutomationPermitted: true,
		},
	}
}

// THE REFUSAL IS THE PROPERTY THAT MAKES CTF MODE A MODE RATHER THAN A BACKDOOR.
//
// ctf mode pre-clears the approval prompt inside scope, because a competition
// has no operator awake to answer one. That trade is reasonable for a disposable
// challenge host and indefensible for a client's production estate. So the two
// kinds of work must produce visibly different artefacts — otherwise the mode is
// just the client path with the brakes off, and somebody eventually uses it that
// way to stop the prompts.
func TestClientReportRefusesACTFRun(t *testing.T) {
	st := state.New()
	st.AddFinding(state.Finding{
		ID: "F1", Title: "SQL injection in id", Severity: state.SeverityHigh,
		Target: "http://127.0.0.1:8080/item", Tool: "webinject", Validated: true,
		Description: "a finding good enough to pass the quality gate on a real engagement",
		Evidence:    "error in your SQL syntax", Impact: "data disclosure",
	})
	r := Build(ctfEngagement(), st)
	if r.Mode != "ctf" {
		t.Fatalf("report mode = %q, want ctf", r.Mode)
	}

	client := BuildClient(r, ClientOptions{})
	if client.ClientRefusal == "" {
		t.Fatal("BuildClient produced a client deliverable from a ctf-mode run")
	}
	// IT MUST NOT EMPTY THE REPORT. The quality gate is on by default, so
	// BuildClient is the ordinary path for every report tyto writes — including
	// the operator's own. The first version of this refusal stripped the
	// findings, and a ctf run that had found 62 things reported none of them.
	// That is data loss wearing caution's clothes.
	if len(client.Findings) != 1 {
		t.Errorf("the refusal emptied the operator's own report: %d finding(s) left of 1",
			len(client.Findings))
	}
	for _, want := range []string{"ctf mode", "approval gate", "mode: pentest", "operator's own"} {
		if !strings.Contains(client.ClientRefusal, want) {
			t.Errorf("the refusal does not mention %q: %s", want, client.ClientRefusal)
		}
	}
}

// And the ordinary path is untouched: a pentest run still builds a client report.
func TestClientReportStillWorksForAPentestRun(t *testing.T) {
	st := state.New()
	st.AddFinding(state.Finding{
		ID: "F1", Title: "SQL injection in id", Severity: state.SeverityHigh,
		Target: "http://127.0.0.1:8080/item", Tool: "webinject", Validated: true,
		Description: "long enough to be useful to a reader of the report",
		Evidence:    "error in your SQL syntax", Impact: "data disclosure",
	})
	r := Build(&engagement.Engagement{ID: "ENG-1", Client: "Acme"}, st)
	if r.Mode != "pentest" {
		t.Fatalf("report mode = %q, want pentest for the default profile", r.Mode)
	}
	client := BuildClient(r, ClientOptions{})
	if client.ClientRefusal != "" {
		t.Fatalf("a pentest run was refused: %s", client.ClientRefusal)
	}
}

// The mode is in the rendered header, always. A reader of an artefact should
// never have to work out which rules produced it.
func TestRenderedHeaderDeclaresCTFMode(t *testing.T) {
	st := state.New()
	md := Render(ctfEngagement(), st)
	for _, want := range []string{"Mode: CTF", "Test CTF 2026", "not a client deliverable", "NOT relaxed"} {
		if !strings.Contains(md, want) {
			t.Errorf("the rendered report does not say %q:\n%s", want, md[:min(600, len(md))])
		}
	}
	// A pentest report is unchanged — no banner at all.
	plain := Render(&engagement.Engagement{ID: "ENG-1", Client: "Acme"}, st)
	if strings.Contains(plain, "Mode:") {
		t.Errorf("a pentest report grew a mode banner:\n%s", plain[:min(400, len(plain))])
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
