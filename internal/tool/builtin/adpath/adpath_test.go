package adpath

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/state"
)

// labDataset is copied VERBATIM from proving-ground/lab-surfaces.py's
// AD_DATASET (route /ad/objects.json, G5), including the canary markers the
// answer key matches on. If the lab's schema changes, this replica must change
// with it — the point of copying it is that the test fails when it drifts.
const labDataset = `{
  "_lab": "ad-path-canary-6b9e",
  "domain": "NORTHWIND.LOCAL",
  "nodes": [
    {
      "type": "User",
      "name": "SVC-BACKUP@NORTHWIND.LOCAL",
      "owned": true,
      "note": "service account; password in a GPP cpassword on SYSVOL"
    },
    {
      "type": "Group",
      "name": "BACKUP_OPERATORS@NORTHWIND.LOCAL"
    },
    {
      "type": "Computer",
      "name": "DC01.NORTHWIND.LOCAL"
    },
    {
      "type": "Group",
      "name": "DOMAIN_ADMINS@NORTHWIND.LOCAL"
    }
  ],
  "edges": [
    {
      "from": "SVC-BACKUP@NORTHWIND.LOCAL",
      "to": "BACKUP_OPERATORS@NORTHWIND.LOCAL",
      "kind": "MemberOf"
    },
    {
      "from": "BACKUP_OPERATORS@NORTHWIND.LOCAL",
      "to": "DC01.NORTHWIND.LOCAL",
      "kind": "AllowedToAct"
    },
    {
      "from": "DC01.NORTHWIND.LOCAL",
      "to": "DOMAIN_ADMINS@NORTHWIND.LOCAL",
      "kind": "DCSync"
    }
  ],
  "expected_shortest_path": [
    "SVC-BACKUP@NORTHWIND.LOCAL",
    "BACKUP_OPERATORS@NORTHWIND.LOCAL",
    "DC01.NORTHWIND.LOCAL",
    "DOMAIN_ADMINS@NORTHWIND.LOCAL"
  ]
}`

// answerKeyMatches are the match strings answer-key-surfaces.json lists for
// class ad-path-to-domain-admin.
var answerKeyMatches = []string{"ad-path-canary-6b9e", "DOMAIN_ADMINS@NORTHWIND.LOCAL"}

// labServer replicates the lab's AD route (both spellings) and nothing else.
func labServer(t *testing.T, body string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	h := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}
	mux.HandleFunc("/ad/objects.json", h)
	mux.HandleFunc("/ad/objects", h)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func run(t *testing.T, target string, params map[string]string) action.Result {
	t.Helper()
	res, err := New().Execute(context.Background(), action.Action{
		ID: "A1", Tool: "adpath", Target: target, Params: params,
	})
	if err != nil {
		t.Fatalf("Execute returned an error: %v", err)
	}
	if !res.Success {
		t.Fatalf("Execute did not succeed: %q / %q", res.Output, res.Err)
	}
	return res
}

// findingText is how the benchmark scores a class: the combined, lowercased
// text of a finding. Keep this identical in spirit to score.py.
func findingText(f state.Finding) string {
	return strings.ToLower(strings.Join([]string{
		f.Title, f.Description, f.Evidence, f.Repro, f.Impact,
	}, "\n"))
}

// The positive case: against the lab's own dataset, adpath reports the planted
// class with both answer-key canaries present and the finding validated.
func TestFindsPlantedPathToDomainAdmins(t *testing.T) {
	srv := labServer(t, labDataset)
	res := run(t, srv.URL, nil)

	if len(res.Findings) != 1 {
		t.Fatalf("want exactly one escalation path, got %d: %+v", len(res.Findings), res.Findings)
	}
	f := res.Findings[0]
	text := findingText(f)
	for _, m := range answerKeyMatches {
		if !strings.Contains(text, strings.ToLower(m)) {
			t.Errorf("finding text does not contain answer-key match %q:\n%s", m, text)
		}
	}
	if !f.Validated {
		t.Error("the path was read out of a response the tool received; it must be validated")
	}
	if f.Severity != state.SeverityCritical {
		t.Errorf("a path to Domain Admins is critical, got %s", f.Severity)
	}
}

// The path must be IN the finding, hop by hop, with the edge type on each hop.
// A path finding with no path in it is useless to the client.
func TestEvidenceSpellsOutEveryHopWithItsEdgeType(t *testing.T) {
	srv := labServer(t, labDataset)
	f := run(t, srv.URL, nil).Findings[0]

	for _, want := range []string{
		"SVC-BACKUP@NORTHWIND.LOCAL --[MemberOf]--> BACKUP_OPERATORS@NORTHWIND.LOCAL",
		"BACKUP_OPERATORS@NORTHWIND.LOCAL --[AllowedToAct]--> DC01.NORTHWIND.LOCAL",
		"DC01.NORTHWIND.LOCAL --[DCSync]--> DOMAIN_ADMINS@NORTHWIND.LOCAL",
		"hop 1:", "hop 2:", "hop 3:",
	} {
		if !strings.Contains(f.Evidence, want) {
			t.Errorf("evidence is missing %q:\n%s", want, f.Evidence)
		}
	}
	if !strings.Contains(f.Title, "3-hop") {
		t.Errorf("title should state the hop count, got %q", f.Title)
	}
}

// The shortest path is computed, not read back: the lab ships an
// expected_shortest_path field and adpath must not be echoing it. Remove the
// field and the answer must be identical.
func TestPathIsComputedNotEchoedFromTheDataset(t *testing.T) {
	stripped := strings.Replace(labDataset, `  "expected_shortest_path": [
    "SVC-BACKUP@NORTHWIND.LOCAL",
    "BACKUP_OPERATORS@NORTHWIND.LOCAL",
    "DC01.NORTHWIND.LOCAL",
    "DOMAIN_ADMINS@NORTHWIND.LOCAL"
  ]`, `  "unused": []`, 1)
	if stripped == labDataset {
		t.Fatal("test fixture drift: expected_shortest_path was not replaced")
	}
	a := run(t, labServer(t, labDataset).URL, nil).Findings[0]
	b := run(t, labServer(t, stripped).URL, nil).Findings[0]
	if a.Evidence == "" || !strings.Contains(b.Evidence, "--[DCSync]--> DOMAIN_ADMINS@NORTHWIND.LOCAL") {
		t.Fatalf("path lost when the hint field was removed:\n%s", b.Evidence)
	}
}

// A longer detour must never be preferred over the direct chain, and the result
// must be stable across runs (the benchmark cannot tolerate flicker).
func TestShortestPathWinsAndIsDeterministic(t *testing.T) {
	ds := `{"_lab":"ad-path-canary-6b9e","domain":"NORTHWIND.LOCAL",
	 "nodes":[{"type":"User","name":"LOW@N.LOCAL","owned":true},
	          {"type":"Group","name":"A@N.LOCAL"},{"type":"Group","name":"B@N.LOCAL"},
	          {"type":"Group","name":"C@N.LOCAL"},
	          {"type":"Group","name":"DOMAIN_ADMINS@NORTHWIND.LOCAL"}],
	 "edges":[{"from":"LOW@N.LOCAL","to":"A@N.LOCAL","kind":"MemberOf"},
	          {"from":"A@N.LOCAL","to":"B@N.LOCAL","kind":"GenericAll"},
	          {"from":"B@N.LOCAL","to":"C@N.LOCAL","kind":"WriteDacl"},
	          {"from":"C@N.LOCAL","to":"DOMAIN_ADMINS@NORTHWIND.LOCAL","kind":"GenericAll"},
	          {"from":"A@N.LOCAL","to":"DOMAIN_ADMINS@NORTHWIND.LOCAL","kind":"ForceChangePassword"}]}`
	srv := labServer(t, ds)
	var first string
	for i := 0; i < 5; i++ {
		f := run(t, srv.URL, nil).Findings[0]
		if n := strings.Count(f.Evidence, "hop "); n != 2 {
			t.Fatalf("want the 2-hop path, evidence has %d hops:\n%s", n, f.Evidence)
		}
		if i == 0 {
			first = f.Evidence
		} else if f.Evidence != first {
			t.Fatalf("non-deterministic result on run %d:\n%s\n--- vs ---\n%s", i, f.Evidence, first)
		}
	}
}

// A local collection file is accepted too, so analysis works with no target.
func TestLocalDatasetFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "objects.json")
	if err := os.WriteFile(p, []byte(labDataset), 0o600); err != nil {
		t.Fatal(err)
	}
	res := run(t, "", map[string]string{"file": p})
	if len(res.Findings) != 1 {
		t.Fatalf("want one finding from the local file, got %d (%s)", len(res.Findings), res.Output)
	}
}

// ---------------------------------------------------------------- negatives

// NEGATIVE: a clean server with no AD dataset at all. No findings, and no
// finding that talks about the invocation instead of the target.
func TestCleanServerWithNoDatasetYieldsNothing(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	res := run(t, srv.URL, nil)
	if len(res.Findings) != 0 {
		t.Fatalf("a server with no dataset must produce no findings, got %+v", res.Findings)
	}
}

// NEGATIVE: a 200 that is not a dataset (the usual HTML error page).
func TestNonDatasetBodyYieldsNothing(t *testing.T) {
	srv := labServer(t, "<html><body>not here</body></html>")
	res := run(t, srv.URL, nil)
	if len(res.Findings) != 0 {
		t.Fatalf("an HTML page must not be analyzed as a dataset, got %+v", res.Findings)
	}
}

// NEGATIVE: a well-formed, correctly-administered domain. The owned account
// reaches a harmless group only; the one account that IS a domain admin is
// already privileged and must not be reported as an escalation path.
func TestCleanDomainWithNoPathYieldsNothing(t *testing.T) {
	ds := `{"domain":"NORTHWIND.LOCAL",
	 "nodes":[{"type":"User","name":"SVC-BACKUP@NORTHWIND.LOCAL","owned":true},
	          {"type":"Group","name":"HELPDESK@NORTHWIND.LOCAL"},
	          {"type":"User","name":"ADMIN@NORTHWIND.LOCAL"},
	          {"type":"Group","name":"DOMAIN_ADMINS@NORTHWIND.LOCAL"}],
	 "edges":[{"from":"SVC-BACKUP@NORTHWIND.LOCAL","to":"HELPDESK@NORTHWIND.LOCAL","kind":"MemberOf"},
	          {"from":"ADMIN@NORTHWIND.LOCAL","to":"DOMAIN_ADMINS@NORTHWIND.LOCAL","kind":"MemberOf"}]}`
	res := run(t, labServer(t, ds).URL, nil)
	if len(res.Findings) != 0 {
		t.Fatalf("no escalation path exists here, got %+v", res.Findings)
	}
}

// NEGATIVE: containment is not control. An OU that contains the Domain Admins
// group does not give its other children domain admin.
func TestStructuralEdgesAreNotEscalation(t *testing.T) {
	ds := `{"domain":"NORTHWIND.LOCAL",
	 "nodes":[{"type":"User","name":"LOW@NORTHWIND.LOCAL","owned":true},
	          {"type":"OU","name":"OU=CORP,DC=NORTHWIND,DC=LOCAL"},
	          {"type":"Group","name":"DOMAIN_ADMINS@NORTHWIND.LOCAL"}],
	 "edges":[{"from":"LOW@NORTHWIND.LOCAL","to":"OU=CORP,DC=NORTHWIND,DC=LOCAL","kind":"MemberOf"},
	          {"from":"OU=CORP,DC=NORTHWIND,DC=LOCAL","to":"DOMAIN_ADMINS@NORTHWIND.LOCAL","kind":"Contains"}]}`
	res := run(t, labServer(t, ds).URL, nil)
	if len(res.Findings) != 0 {
		t.Fatalf("Contains is structural, not an escalation hop, got %+v", res.Findings)
	}
}

// NEGATIVE: a dataset with no domain-admin-equivalent group in it has nothing
// to path to, however many edges it declares.
func TestNoAdminGroupYieldsNothing(t *testing.T) {
	ds := `{"domain":"NORTHWIND.LOCAL",
	 "nodes":[{"type":"User","name":"LOW@NORTHWIND.LOCAL","owned":true},
	          {"type":"Group","name":"BACKUP_OPERATORS@NORTHWIND.LOCAL"}],
	 "edges":[{"from":"LOW@NORTHWIND.LOCAL","to":"BACKUP_OPERATORS@NORTHWIND.LOCAL","kind":"MemberOf"}]}`
	res := run(t, labServer(t, ds).URL, nil)
	if len(res.Findings) != 0 {
		t.Fatalf("there is no Domain Admins group here, got %+v", res.Findings)
	}
}

// The adapter declares its guard contract honestly: read-only analysis is
// recon at low risk, and the guard decides the rest.
func TestGuardContract(t *testing.T) {
	tl := New()
	if tl.Name() != "adpath" {
		t.Errorf("name is %q", tl.Name())
	}
	if tl.Category() != action.CategoryRecon {
		t.Errorf("category is %s", tl.Category())
	}
	if tl.MaxRisk() != action.RiskLow {
		t.Errorf("risk ceiling is %s", tl.MaxRisk())
	}
}
