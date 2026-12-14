package mcpsrv

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/audit"
	"github.com/dukotah/tyto/internal/evidence"
	"github.com/dukotah/tyto/internal/guard"
	"github.com/dukotah/tyto/internal/report"
	"github.com/dukotah/tyto/internal/state"
	"github.com/dukotah/tyto/internal/tool"
)

// httpTool is a tool that issues a REAL HTTP request, the way an adapter does:
// its own &http.Client with a NIL Transport, which net/http resolves to the
// process default per request — which is where evidence.Install puts the
// recorder. A fakeTool cannot exercise the archive at all, which is why the
// binding gap this file covers survived so long.
type httpTool struct{ url string }

func (httpTool) Name() string              { return "httpprobe" }
func (httpTool) Category() action.Category { return action.CategoryRecon }
func (httpTool) MaxRisk() action.RiskLevel { return action.RiskPassive }

func (h httpTool) Execute(ctx context.Context, a action.Action) (action.Result, error) {
	res := action.Result{ActionID: a.ID, Tool: "httpprobe", StartedAt: time.Now().UTC()}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.url, nil)
	if err != nil {
		res.Err = err.Error()
		return res, nil
	}
	cl := &http.Client{Timeout: 5 * time.Second}
	resp, err := cl.Do(req)
	if err != nil {
		res.Err = err.Error()
		return res, nil
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	res.Success = true
	res.Output = string(b)
	res.FinishedAt = time.Now().UTC()
	return res, nil
}

// TestChainCapabilityFindingCitesTheStagesOwnExchange closes a proof-binding
// gap with a measured consequence.
//
// A stage's capability finding is minted AFTER the chain finishes, from the
// ledger. The exchanges the stage archived were bound to the ADAPTER's
// findings, so the capability finding — the one an answer key matches on and
// the one that carries the rung — cited nothing. internal/report flagged it
// "validated but cites no exchange" and the benchmark's proof gate refused to
// credit it, which is why the segmented lab read 21/23 proven while having
// demonstrably crossed the priv-esc tier: edge-privesc-sudo-tar was found,
// claimed and withheld.
func TestChainCapabilityFindingCitesTheStagesOwnExchange(t *testing.T) {
	lab := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A command-execution readout: the stage proves it ran a command and the
		// far end answered with its identity. This exercises the evidence-binding
		// seam, not the privilege plane — a PRIVILEGE grant now rests on an
		// executor-issued session readback (R1), which an HTTP adapter has no
		// channel for and which therefore fails closed, so the capability this
		// stage crosses here is the foothold one an HTTP exchange can actually
		// prove.
		_, _ = io.WriteString(w, "uid=1001(svc-deploy) gid=1001(svc-deploy) groups=1001(svc-deploy)\n")
	}))
	defer lab.Close()

	reg := tool.NewRegistry()
	reg.MustRegister(httpTool{url: lab.URL})
	snap := map[string]guard.ToolMeta{}
	for _, tl := range reg.All() {
		snap[tl.Name()] = guard.ToolMeta{Category: tl.Category(), MaxRisk: tl.MaxRisk()}
	}
	eng := testEngagement()
	var sink strings.Builder
	srv := New(eng, reg, guard.New(eng, snap, nil), audit.NewLog(&sink))

	store := evidence.NewMemStore()
	restore, already := evidence.Install(store)
	if already {
		t.Skip("an archive is already installed in this process")
	}
	defer restore()
	srv.SetEvidence(store)

	out, isErr := srv.Call(context.Background(), "tyto_chain_run", map[string]any{
		"id": "CH-PROOF-1", "name": "one rung, proved by its own traffic",
		"stages": `[
          {"id":"s1-foothold","name":"execute a command on the edge host",
           "action":{"tool":"httpprobe","target":"` + lab.URL + `"},
           "proof":"uid=\\d+",
           "gains":[{"kind":"command_exec"}]}
        ]`,
	})
	if isErr {
		t.Fatalf("tyto_chain_run errored: %s", out)
	}

	// The capability finding exists...
	var capID string
	for _, f := range srv.State().Findings() {
		if strings.Contains(f.Title, "Capability proven by chain stage") {
			capID = f.ID
		}
	}
	if capID == "" {
		t.Fatalf("no capability finding reached the state:\n%s", out)
	}
	// ...and it cites the exchange the STAGE issued, not a transcript of it.
	recs := store.For(capID)
	if len(recs) == 0 {
		t.Fatal("the capability finding cites no exchange: the traffic that proved the " +
			"rung was bound only to the adapter's own findings, so the proof gate " +
			"withholds credit for a tier the run actually crossed")
	}
	if !strings.Contains(recs[0].ResponseBody, "uid=1001(svc-deploy)") {
		t.Errorf("the cited exchange is not the one that proved the stage: %q", recs[0].ResponseBody)
	}

	// And the report agrees: proven, by an exchange, not merely claimed.
	rep := report.BuildWithEvidence(eng, srv.State(), store)
	// FindingView carries the title rather than the id, so match on the title
	// the capability finding is minted with.
	var seen bool
	for _, f := range rep.Findings {
		if !strings.Contains(f.Title, "Capability proven by chain stage") {
			continue
		}
		seen = true
		if f.Unproven {
			t.Errorf("the capability finding is still flagged unproven: %q", f.ProofNote)
		}
		if len(f.EvidenceRecords) == 0 {
			t.Error("the report shows the capability finding citing no exchange")
		}
	}
	if !seen {
		t.Fatal("the capability finding did not reach the report")
	}
	if rep.Totals.ProvenByExchange == 0 {
		t.Error("nothing was counted as proven by an exchange")
	}
	if gaps := report.ProofGaps(rep); len(gaps) != 0 {
		for _, g := range gaps {
			t.Errorf("proof gap remains: %s — %s", g.Title, g.ProofNote)
		}
	}
}

// TestChainSuggestProposesFromTheSessionsOwnFacts covers the MCP door onto
// synthesis. A driver holding only tyto_chain_run has to compose the stage
// array itself — pick the tools, wire the preconditions, write the proof
// regexp, name the carried values — and the measured gap says that is where
// autonomy is lost: with a hand-written ladder the engine crosses five tiers,
// unattended it stops at foothold.
func TestChainSuggestProposesFromTheSessionsOwnFacts(t *testing.T) {
	// cmdexec is armed here because synthesis only ever proposes tools the
	// build actually has: an unarmed stage would make the chain runner refuse
	// the whole proposal.
	srv, _ := newTestServer(t, probeTool(), &fakeTool{name: "cmdexec",
		cat: action.CategoryExploit, risk: action.RiskHigh,
		out: "uid=1001(svc-deploy) gid=1001(svc-deploy)"})

	// Nothing observed yet: the honest answer is "nothing to propose", with the
	// next thing to do named rather than an empty list.
	out, isErr := srv.Call(context.Background(), "tyto_chain_suggest", map[string]any{})
	if isErr {
		t.Fatalf("tyto_chain_suggest errored: %s", out)
	}
	if !strings.Contains(out, "NOTHING TO PROPOSE") {
		t.Errorf("an empty session should say so plainly:\n%s", out)
	}
	if !strings.Contains(out, "webinject") {
		t.Errorf("the empty answer should name what to do next:\n%s", out)
	}

	// Now give the session what a real run gives it: a confirmed injection.
	srv.State().AddFinding(state.Finding{
		ID: "F-inj", Tool: "webinject", Title: "Command injection in parameter host",
		Target: "http://127.0.0.1:8080/diag?host=127.0.0.2", Severity: state.SeverityCritical,
		Validated: true,
	})
	out, isErr = srv.Call(context.Background(), "tyto_chain_suggest", map[string]any{})
	if isErr {
		t.Fatalf("tyto_chain_suggest errored: %s", out)
	}
	for _, want := range []string{"PROPOSED CHAIN", "cmdexec", "proof:", "stages for tyto_chain_run"} {
		if !strings.Contains(out, want) {
			t.Errorf("the proposal is missing %q:\n%s", want, out)
		}
	}
	// It must be a PROPOSAL, said in words, not an instruction.
	if !strings.Contains(out, "PROPOSAL") {
		t.Errorf("the reply does not say it is a proposal:\n%s", out)
	}
	// The JSON block has to be exactly what tyto_chain_run accepts.
	i := strings.Index(out, "stages for tyto_chain_run:")
	raw := strings.TrimSpace(out[i+len("stages for tyto_chain_run:"):])
	var stages []map[string]any
	if err := json.Unmarshal([]byte(raw), &stages); err != nil {
		t.Fatalf("the stage block is not valid JSON (%v):\n%s", err, raw)
	}
	if len(stages) == 0 {
		t.Fatal("the stage block is empty")
	}
	run, isErr := srv.Call(context.Background(), "tyto_chain_run", map[string]any{
		"id": "CH-FROM-SUGGEST", "stages": raw,
	})
	if isErr {
		t.Fatalf("the proposal was not runnable by tyto_chain_run: %s", run)
	}

	// And synthesis executed nothing itself: the only thing that ran is the
	// chain the test dispatched above.
	if strings.Contains(out, "[OK]") {
		t.Error("the suggestion reply looks like an execution result; it must execute nothing")
	}
}
