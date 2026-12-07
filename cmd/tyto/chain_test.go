package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/dukotah/tyto/internal/chain"
)

// End to end through the REAL `tyto chain run`: the cobra command, the real
// registry, the real guard built from a real engagement file, the real audit
// log. Nothing here is a stub, because the thing being proven is that the
// production driver works — and a driver proven against a fake dispatch is the
// defect this whole wave is about, wearing a test as a disguise.
//
// The lab is a Go httptest server rather than proving-ground/lab-multihost.py,
// for two reasons: the multihost lab's ports are held by another process on this
// box, and a test that depends on a python lab being up measures the lab's
// availability as much as the driver. The chain machinery is identical either
// way — Expand, carry rules, the guard per stage, the proof gate.
//
// WHY THE CARRIED VALUE TRAVELS IN A RESPONSE HEADER: no adapter in the arsenal
// today returns an arbitrary response BODY as its Output (that is the httpfetch
// adapter, which is another lane's deliverable). httpprobe does surface the
// Server header, so that is where this lab puts the token. What the chain is
// being asked to do is unchanged: extract a value a stage produced, substitute
// it into a later stage's target, and prove the later stage.
func TestChainRunCarriesStateAndGrantsOnlyWhatItProved(t *testing.T) {
	const token = "pv_7c1d9f4ab2e84e51"

	// vaultQuery records the query string the SECOND stage arrived with. It is
	// the whole point of the substitution assertion: a carried value that is
	// only checked in the chain record could have been read back out of the same
	// map it was written into. This checks it reached the wire.
	var vaultQuery atomic.Value
	vaultQuery.Store("")

	lab := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The pivot token leaks in a header the recon stage can observe.
		w.Header().Set("Server", token)
		if strings.HasPrefix(r.URL.Path, "/vault") {
			vaultQuery.Store(r.URL.RawQuery)
			w.WriteHeader(http.StatusOK)
			fmt.Fprintln(w, "DENIED: this lab never hands out a root shell")
			return
		}
		w.WriteHeader(http.StatusOK)
		fmt.Fprintln(w, "<html><title>chain driver lab</title>edge service</html>")
	}))
	defer lab.Close()

	dir := t.TempDir()
	engPath := filepath.Join(dir, "eng.yaml")
	// The engagement is written AFTER the lab binds, so the in-scope URL is the
	// port it really got. Loopback only, self-attested: the same boundary every
	// other test in this repo runs inside.
	eng := fmt.Sprintf(`
id: LAB-CHAIN-DRIVER
client: Chain driver lab (self-owned, loopback)
authorization:
  authorized_by: Owner (self-attested local lab)
  authorized_on: 2026-12-06
  agreement_ref: self-owned-lab
  mode: self-attested
scope:
  in_scope:
    - type: url
      value: %s
    - type: ip
      value: 127.0.0.1
  out_of_scope: []
rules_of_engagement:
  max_risk: medium
  allowed_categories: [recon, scan]
  forbidden_categories: [post-exploit, dos]
`, lab.URL)
	if err := os.WriteFile(engPath, []byte(eng), 0o644); err != nil {
		t.Fatal(err)
	}

	chainPath := filepath.Join(dir, "two-stage.json")
	chainJSON := fmt.Sprintf(`{
  "id": "CH-DRIVER-1",
  "name": "driver proof: recon grants, unproven priv-esc grants nothing",
  "stages": [
    {
      "id": "s1-recon",
      "name": "observe the edge service and carry its pivot token",
      "action": {"tool": "httpprobe", "target": %q,
                 "rationale": "establish the service and lift the token it discloses"},
      "proof": "-> 200",
      "carries": [{"name": "base", "pattern": "^(\\S+) ->"},
                  {"name": "token", "pattern": "server=\"([^\"]+)\""}],
      "gains": [{"kind": "enumerate", "note": "live HTTP service observed directly"}]
    },
    {
      "id": "s2-escalate",
      "name": "present the carried token and claim command execution",
      "requires": [{"kind": "enumerate"}],
      "action": {"tool": "httpprobe", "target": "${base}/vault?t=${token}",
                 "rationale": "the token carried out of s1 is the only way in"},
      "proof": "uid=0\\(root\\)",
      "gains": [{"kind": "command_exec", "note": "claims a root shell"}]
    }
  ]
}
`, lab.URL)
	if err := os.WriteFile(chainPath, []byte(chainJSON), 0o644); err != nil {
		t.Fatal(err)
	}

	statePath := filepath.Join(dir, "done.chain.json")
	reportPath := filepath.Join(dir, "report.md")
	auditPath := filepath.Join(dir, "audit.jsonl")

	var out strings.Builder
	root := newRootCmd()
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs([]string{"chain", "run",
		"--engagement", engPath,
		"--chain", chainPath,
		"--state", statePath,
		"--report-out", reportPath,
		"--audit", auditPath,
		"--approvals", filepath.Join(dir, "approvals.json"),
	})
	if err := root.Execute(); err != nil {
		t.Fatalf("tyto chain run: %v\n%s", err, out.String())
	}
	t.Logf("tyto chain run output:\n%s", out.String())

	// ---- the chain the driver persisted ------------------------------------
	done, err := chain.Load(statePath)
	if err != nil {
		t.Fatalf("the driver did not leave a readable chain at %s: %v", statePath, err)
	}
	if len(done.Stages) != 2 {
		t.Fatalf("recorded %d stages, want 2", len(done.Stages))
	}
	s1, s2 := done.Stages[0], done.Stages[1]

	if s1.Status != chain.StatusSucceeded {
		t.Fatalf("stage %s = %s (%s)", s1.ID, s1.Status, s1.Reason)
	}
	if s1.Verdict == "" {
		t.Errorf("stage %s has no guard verdict recorded: a stage that reached an "+
			"adapter without a verdict is the one thing this driver may never do", s1.ID)
	}

	// The state really was carried, and really was substituted into stage 2's
	// target before the guard saw it.
	if done.Carried["token"] != token {
		t.Errorf("carried token = %q, want %q", done.Carried["token"], token)
	}
	if done.Carried["base"] != lab.URL {
		t.Errorf("carried base = %q, want %q", done.Carried["base"], lab.URL)
	}
	if got := vaultQuery.Load().(string); got != "t="+token {
		t.Errorf("stage 2 reached the lab with query %q, want %q — the carried value "+
			"never made it onto the wire, so the chain was three unrelated actions",
			got, "t="+token)
	}

	// The proof gate. Stage 2's tool ran and reported success; its proof pattern
	// did not match, so the stage FAILED and its capability was not granted.
	// This is the inflation the ledger exists to prevent: a tool's success flag
	// means the tool ran, not that the step worked.
	if s2.Status != chain.StatusFailed {
		t.Fatalf("stage %s = %s, want failed: its proof pattern cannot match this "+
			"lab's response, so the stage must not count", s2.ID, s2.Status)
	}
	if !strings.Contains(s2.Reason, "proof") {
		t.Errorf("stage %s failed for %q, want the proof-pattern reason", s2.ID, s2.Reason)
	}

	granted := map[chain.Kind]bool{}
	for _, c := range done.LedgerCaps {
		granted[c.Kind] = true
	}
	if !granted[chain.KindEnumerate] {
		t.Errorf("the proven stage granted nothing; ledger = %+v", done.LedgerCaps)
	}
	if granted[chain.KindCommandExec] {
		t.Fatalf("command_exec was granted by a stage whose proof did not match: the "+
			"ledger is reporting a capability the run never demonstrated. ledger = %+v",
			done.LedgerCaps)
	}
	if done.Depth != 1 {
		t.Errorf("measured depth = %d, want 1 (recon only): %+v", done.Depth, done.Rungs)
	}
	if done.MaxDepth != chain.MaxDepth() {
		t.Errorf("max depth = %d, want %d", done.MaxDepth, chain.MaxDepth())
	}
	if done.Engagement != "LAB-CHAIN-DRIVER" {
		t.Errorf("chain not bound to its engagement: %q", done.Engagement)
	}
	if done.ScopeHash == "" {
		t.Error("chain carries no scope hash, so a replay against a widened engagement " +
			"would not be detectable against the record")
	}

	// ---- the chain reached the report and the audit log --------------------
	rep, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatalf("read report: %v", err)
	}
	for _, want := range []string{"## Exploitation chains", "Chain depth: **1/5**",
		"s1-recon", "s2-escalate", "Capability ledger", "enumerate"} {
		if !strings.Contains(string(rep), want) {
			t.Errorf("the report does not carry the chain: missing %q", want)
		}
	}
	// The stage ladder DOES name command_exec, in stage 2's "gained" column: that
	// column is what the stage claimed, and a reader has to see what was claimed
	// and stopped. The capability LEDGER is the part that must not list it, and
	// its rows start with the bare kind — so that, not the substring, is the
	// assertion. A ledger row for an unproven capability is the report telling
	// the client the run can do something it never demonstrated.
	if strings.Contains(string(rep), "| command_exec |") {
		t.Error("the report's capability ledger has a command_exec row, which no stage proved")
	}

	trail, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	for _, want := range []string{`"kind":"authorization"`, `"kind":"decision"`,
		`"kind":"chain_stage"`, `"chain":"CH-DRIVER-1"`} {
		if !strings.Contains(string(trail), want) {
			t.Errorf("the audit trail is missing %s: a chain that ran and left no "+
				"record is a chain that cannot be defended", want)
		}
	}
}

// A chain naming a tool that is not registered is refused BEFORE anything runs.
// Unknown tool fails closed is the guard's rule; the driver must not get a
// weaker version of it by discovering the problem at the stage that trips over
// it, after earlier stages have already touched the target.
func TestChainRunRefusesAnUnregisteredTool(t *testing.T) {
	dir := t.TempDir()
	engPath := filepath.Join(dir, "eng.yaml")
	if err := os.WriteFile(engPath, []byte(`
id: LAB-CHAIN-REFUSE
client: Chain driver lab (self-owned, loopback)
authorization:
  authorized_by: Owner (self-attested local lab)
  authorized_on: 2026-12-06
  agreement_ref: self-owned-lab
  mode: self-attested
scope:
  in_scope:
    - type: ip
      value: 127.0.0.1
  out_of_scope: []
rules_of_engagement:
  max_risk: low
  allowed_categories: [recon]
  forbidden_categories: [post-exploit, dos]
`), 0o644); err != nil {
		t.Fatal(err)
	}
	chainPath := filepath.Join(dir, "bogus.json")
	if err := os.WriteFile(chainPath, []byte(`{
  "id": "CH-BOGUS-1",
  "name": "a chain naming a tool that does not exist",
  "stages": [
    {"id": "s1", "name": "reach for a tool nobody armed",
     "action": {"tool": "definitely-not-a-registered-tool", "target": "http://127.0.0.1:1"},
     "gains": [{"kind": "command_exec"}]}
  ]
}
`), 0o644); err != nil {
		t.Fatal(err)
	}

	var out strings.Builder
	root := newRootCmd()
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs([]string{"chain", "run",
		"--engagement", engPath,
		"--chain", chainPath,
		"--state", filepath.Join(dir, "done.json"),
		"--audit", filepath.Join(dir, "audit.jsonl"),
		"--approvals", filepath.Join(dir, "approvals.json"),
	})
	err := root.Execute()
	if err == nil {
		t.Fatalf("a chain naming an unregistered tool was accepted:\n%s", out.String())
	}
	if !strings.Contains(err.Error(), "no such tool") {
		t.Errorf("refused for the wrong reason: %v", err)
	}
	// Nothing ran, so there is no chain record at all. That is the stronger
	// refusal: the chain was rejected before its first stage, not halted at it.
	if _, serr := os.Stat(filepath.Join(dir, "done.json")); serr == nil {
		done, lerr := chain.Load(filepath.Join(dir, "done.json"))
		if lerr == nil && (done.Stages[0].Status == chain.StatusSucceeded || len(done.LedgerCaps) > 0) {
			t.Fatalf("an unregistered tool ran or granted something: %+v", done)
		}
	}
}

// `tyto chain show` and `tyto chain list` must execute nothing. The guarantee is
// worth a test because these are the commands an operator reaches for while
// deciding whether to run a chain at all.
func TestChainShowAndListAreReadOnly(t *testing.T) {
	dir := t.TempDir()
	c := chain.New("CH-READONLY-1", "a chain nobody is running",
		&chain.Stage{ID: "s1", Name: "probe",
			Action: chain.StageAction{Tool: "httpprobe", Target: "http://127.0.0.1:8080"},
			Gains:  []chain.Capability{{Kind: chain.KindEnumerate}}})
	path := filepath.Join(dir, "readonly.json")
	if err := c.Save(path); err != nil {
		t.Fatal(err)
	}

	var out strings.Builder
	root := newRootCmd()
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs([]string{"chain", "show", path})
	if err := root.Execute(); err != nil {
		t.Fatalf("chain show: %v\n%s", err, out.String())
	}
	// Markdown headlines a chain by its Name and a stage by its Name, falling
	// back to the id, so those are what a reader sees.
	for _, want := range []string{"Exploitation chains", "a chain nobody is running",
		"httpprobe", "pending"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("chain show output missing %q:\n%s", want, out.String())
		}
	}
	if !strings.Contains(out.String(), "0 of 1 stages succeeded") {
		t.Errorf("chain show credited a stage on a chain it never ran:\n%s", out.String())
	}

	out.Reset()
	root = newRootCmd()
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs([]string{"chain", "list", dir})
	if err := root.Execute(); err != nil {
		t.Fatalf("chain list: %v\n%s", err, out.String())
	}
	for _, want := range []string{"CH-READONLY-1", "httpprobe", "1 stage(s)"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("chain list output missing %q:\n%s", want, out.String())
		}
	}
}
