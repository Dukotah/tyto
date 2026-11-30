package readmodel_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dukotah/tyto/internal/engagement"
	"github.com/dukotah/tyto/internal/evidence"
	"github.com/dukotah/tyto/internal/readmodel"
	"github.com/dukotah/tyto/internal/state"
)

func seed(t *testing.T) (*readmodel.Source, *state.State) {
	t.Helper()
	st := state.New()
	st.AddAsset(&state.Asset{ID: "a1", Type: "host", Value: "127.0.0.1", FoundBy: "nmap"})
	st.AddAsset(&state.Asset{ID: "a2", Type: "url", Value: "http://127.0.0.1:8080/login", FoundBy: "webcrawl"})
	st.AddFinding(state.Finding{ID: "F-1", Title: "low", Severity: state.SeverityLow, Target: "127.0.0.1", Validated: true})
	st.AddFinding(state.Finding{ID: "F-2", Title: "crit", Severity: state.SeverityCritical, Target: "127.0.0.1"})
	st.AddCredential(state.Credential{ID: "C-1", Username: "admin", Secret: "hunter2-not-a-real-secret", Target: "127.0.0.1"})

	eng := &engagement.Engagement{
		ID:            "ENG-1",
		Client:        "lab",
		Authorization: engagement.Authorization{AuthorizedBy: "operator", AuthorizedOn: "2026-11-30", AgreementRef: "self/lab", Mode: "self-attested"},
		Scope:         engagement.Scope{InScope: []engagement.Target{{Type: engagement.TargetIP, Value: "127.0.0.1"}}},
		RoE:           engagement.RoE{MaxRisk: "medium"},
	}
	return &readmodel.Source{Eng: eng, St: st, Ev: evidence.NewMemStore()}, st
}

// TestProjectionMatchesState is the one-source-of-truth check: the numbers the
// read model reports are the state's own numbers, not a recount. The MCP
// knowledge view prints the same three counts in prose; if these ever diverge,
// the console and the operator's agent are looking at different runs.
func TestProjectionMatchesState(t *testing.T) {
	src, st := seed(t)
	run, err := src.Run()
	if err != nil {
		t.Fatal(err)
	}
	if run.Counts.Findings != len(st.Findings()) {
		t.Errorf("findings %d, state has %d", run.Counts.Findings, len(st.Findings()))
	}
	if run.Counts.Assets != len(st.Assets()) {
		t.Errorf("assets %d, state has %d", run.Counts.Assets, len(st.Assets()))
	}
	if run.Counts.Credentials != len(st.Credentials()) {
		t.Errorf("credentials %d, state has %d", run.Counts.Credentials, len(st.Credentials()))
	}
	if run.Counts.GraphNodes != len(st.Graph()) {
		t.Errorf("graph nodes %d, state has %d", run.Counts.GraphNodes, len(st.Graph()))
	}
	if run.Counts.ValidatedFindings != 1 {
		t.Errorf("validated %d, want 1", run.Counts.ValidatedFindings)
	}
	if len(src.Findings(readmodel.FindingQuery{})) != len(st.Findings()) {
		t.Errorf("finding list length diverges from state")
	}
}

// TestNoCredentialSecretIsProjected: the run counts credentials; nothing in the
// read model carries the secret, the hash or the username.
func TestNoCredentialSecretIsProjected(t *testing.T) {
	src, _ := seed(t)
	run, err := src.Run()
	if err != nil {
		t.Fatal(err)
	}
	payload := struct {
		Run      readmodel.Run        `json:"run"`
		Assets   []readmodel.Asset    `json:"assets"`
		Findings []readmodel.Finding  `json:"findings"`
		Appr     []readmodel.Approval `json:"approvals"`
	}{run, src.Assets(""), src.Findings(readmodel.FindingQuery{}), src.Approvals()}

	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"hunter2-not-a-real-secret", "\"admin\""} {
		if strings.Contains(string(raw), forbidden) {
			t.Errorf("read model leaks credential material %q", forbidden)
		}
	}
	if run.Counts.Credentials != 1 {
		t.Errorf("credential count %d, want 1 (the count is the only credential signal)", run.Counts.Credentials)
	}
}

func TestRunRequiresEngagement(t *testing.T) {
	src := &readmodel.Source{St: state.New()}
	if _, err := src.Run(); !errors.Is(err, readmodel.ErrNoRun) {
		t.Errorf("err = %v, want ErrNoRun", err)
	}
}

func TestNilDependenciesProjectEmptyNotPanic(t *testing.T) {
	src := &readmodel.Source{}
	if got := src.Assets(""); len(got) != 0 {
		t.Errorf("assets %v", got)
	}
	if got := src.Findings(readmodel.FindingQuery{}); len(got) != 0 {
		t.Errorf("findings %v", got)
	}
	if got := src.Approvals(); len(got) != 0 {
		t.Errorf("approvals %v", got)
	}
	if _, err := src.Asset("x"); !errors.Is(err, readmodel.ErrNotFound) {
		t.Errorf("asset err %v", err)
	}
	if _, err := src.Evidence("x"); !errors.Is(err, readmodel.ErrNotFound) {
		t.Errorf("evidence err %v", err)
	}
}

func TestFindingOrderingIsSeverityThenRecency(t *testing.T) {
	st := state.New()
	base := time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC)
	st.AddFinding(state.Finding{ID: "A", Title: "a", Severity: state.SeverityHigh, Target: "t1", FoundAt: base})
	st.AddFinding(state.Finding{ID: "B", Title: "b", Severity: state.SeverityHigh, Target: "t2", FoundAt: base.Add(time.Hour)})
	st.AddFinding(state.Finding{ID: "C", Title: "c", Severity: state.SeverityInfo, Target: "t3", FoundAt: base.Add(2 * time.Hour)})

	got := (&readmodel.Source{St: st}).Findings(readmodel.FindingQuery{})
	want := []string{"B", "A", "C"}
	for i, id := range want {
		if got[i].ID != id {
			t.Fatalf("order %v, want %v", ids(got), want)
		}
	}
}

func ids(fs []readmodel.Finding) []string {
	out := make([]string, 0, len(fs))
	for _, f := range fs {
		out = append(out, f.ID)
	}
	return out
}

func TestAssetDetailCarriesEdgesAndCoverage(t *testing.T) {
	st := state.New()
	st.AddAsset(&state.Asset{ID: "a1", Type: "host", Value: "127.0.0.1", FoundBy: "nmap"})
	st.AddCoverage(state.CoverageAnchor{AssetRef: "127.0.0.1", Kind: state.CoverageAction, Ref: "nmap", Direction: "ports", At: time.Now().UTC()})

	src := &readmodel.Source{St: st}
	var key string
	for _, n := range st.Graph() {
		if n.Value == "127.0.0.1" {
			key = n.Key
		}
	}
	a, err := src.Asset(key)
	if err != nil {
		t.Fatal(err)
	}
	if !a.Covered {
		t.Errorf("asset not marked covered despite an anchor")
	}
	if len(a.Coverage) == 0 {
		t.Errorf("asset detail carries no coverage anchors")
	}
	if a.Provenance.Tool == "" && a.Provenance.Action == "" {
		t.Errorf("asset detail lost provenance: %+v", a.Provenance)
	}
}

func TestEvidenceProjection(t *testing.T) {
	st := state.New()
	st.AddFinding(state.Finding{ID: "F-1", Title: "xss", Severity: state.SeverityHigh, Target: "http://127.0.0.1/"})
	ev := evidence.NewMemStore()
	id := ev.Put(evidence.Record{Method: "GET", URL: "http://127.0.0.1/?q=1", Status: 200})
	ev.Associate("F-1", id)

	src := &readmodel.Source{St: st, Ev: ev}
	recs, err := src.FindingEvidence("F-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 || recs[0].EvidenceID != id || recs[0].FindingID != "F-1" {
		t.Fatalf("evidence projection %+v", recs)
	}
	if _, err := src.FindingEvidence("NOPE"); !errors.Is(err, readmodel.ErrNotFound) {
		t.Errorf("unknown finding evidence err %v, want ErrNotFound", err)
	}
	one, err := src.Evidence(id)
	if err != nil || one.URL != "http://127.0.0.1/?q=1" {
		t.Errorf("evidence by id: %+v %v", one, err)
	}
}

type fakeAppr struct{ recs []readmodel.ApprovalRecord }

func (f fakeAppr) PendingApprovals() []readmodel.ApprovalRecord { return f.recs }

func TestApprovalsAreOldestFirstAndReadOnly(t *testing.T) {
	base := time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC)
	src := &readmodel.Source{St: state.New(), Appr: fakeAppr{recs: []readmodel.ApprovalRecord{
		{ID: "two", RequestedAt: base.Add(time.Minute)},
		{ID: "one", RequestedAt: base},
	}}}
	got := src.Approvals()
	if len(got) != 2 || got[0].ID != "one" {
		t.Fatalf("approvals %+v", got)
	}
	if _, err := src.Approval("nope"); !errors.Is(err, readmodel.ErrNotFound) {
		t.Errorf("unknown approval err %v", err)
	}
	// The projection exposes no way back: ApprovalReader is read-only by type.
	var _ interface {
		PendingApprovals() []readmodel.ApprovalRecord
	} = src.Appr
}
