package run

import (
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/engagement"
	"github.com/dukotah/tyto/internal/state"
)

// TestAssessTheAPIDecomposes is item B2's example, literally: the objective a
// client actually writes becomes a tree with per-node status, not a sentence the
// report echoes back.
func TestAssessTheAPIDecomposes(t *testing.T) {
	g := Decompose([]string{"Assess the API"})
	roots := g.Roots()
	if len(roots) != 1 {
		t.Fatalf("one objective should give one root, got %d", len(roots))
	}
	kids := g.Children(roots[0].ID)
	if len(kids) < 4 {
		t.Fatalf("'Assess the API' should decompose into at least 4 sub-goals, got %d", len(kids))
	}
	var titles []string
	for _, k := range kids {
		titles = append(titles, k.Title)
		if k.ParentID != roots[0].ID {
			t.Fatalf("sub-goal %q is not parented to the objective", k.ID)
		}
		if k.Status != GoalPending {
			t.Fatalf("a fresh sub-goal should be pending, got %q", k.Status)
		}
	}
	joined := strings.ToLower(strings.Join(titles, " | "))
	for _, want := range []string{"endpoint", "injection", "authentication"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("API decomposition is missing %q: %s", want, joined)
		}
	}
	c := g.CompletionOf(roots[0].ID)
	if c.Met != 0 || c.Total != len(kids) || c.Percent != 0 {
		t.Fatalf("a run that has done nothing must report 0%%: %+v", c)
	}
	t.Logf("Assess the API → %d sub-goals: %s", len(kids), strings.Join(titles, " | "))
}

// TestReconcileMarksGoalsFromStateOnly proves a goal is met because of observed
// state, never because something claimed it was.
func TestReconcileMarksGoalsFromStateOnly(t *testing.T) {
	g := Decompose([]string{"Assess the API"})
	st := state.New()

	g.Reconcile(st)
	if c := g.OverallCompletion(); c.Met != 0 {
		t.Fatalf("empty state must meet nothing, got %+v", c)
	}
	for _, k := range g.Children("G1") {
		if k.Detail == "" {
			t.Fatalf("a pending goal must explain itself: %+v", k)
		}
	}

	// An endpoint asset closes the discovery sub-goal and nothing else.
	st.AddAsset(&state.Asset{ID: "e1", Type: "endpoint", Value: "http://127.0.0.1:8080/api/v1/items?id=1"})
	g.Reconcile(st)
	c := g.CompletionOf("G1")
	if c.Met != 1 {
		t.Fatalf("one endpoint should meet exactly one sub-goal, got %d (%+v)", c.Met, g.Goals)
	}
	if root, _ := g.Get("G1"); root.Status != GoalActive {
		t.Fatalf("a partially met objective should be active, got %q", root.Status)
	}

	// A coverage anchor proving sqliexploit RAN closes the injection sub-goal.
	st.AddCoverage(state.CoverageAnchor{AssetRef: "e1", Kind: state.CoverageAction, Ref: "sqliexploit"})
	g.Reconcile(st)
	if got := g.CompletionOf("G1").Met; got != 2 {
		t.Fatalf("a recorded sqliexploit action should meet the injection sub-goal, got %d met", got)
	}
	var injDetail string
	for _, k := range g.Children("G1") {
		if strings.Contains(k.Title, "injection") {
			injDetail = k.Detail
		}
	}
	if !strings.Contains(injDetail, "sqliexploit") {
		t.Fatalf("the met injection goal should cite the action that closed it, got %q", injDetail)
	}
}

// TestReconcileIsIdempotent — goals are measurement; reading state must not
// change the answer on a second look.
func TestReconcileIsIdempotent(t *testing.T) {
	g := Decompose([]string{"Assess the web portal"})
	st := state.New()
	st.AddAsset(&state.Asset{ID: "h", Type: "endpoint", Value: "http://127.0.0.1/x"})
	st.AddCoverage(state.CoverageAnchor{AssetRef: "h", Kind: state.CoverageAction, Ref: "corscheck"})
	g.Reconcile(st)
	first := g.OverallCompletion()
	for i := 0; i < 5; i++ {
		g.Reconcile(st)
	}
	if got := g.OverallCompletion(); got != first {
		t.Fatalf("Reconcile is not idempotent: %+v then %+v", first, got)
	}
}

func TestTemplateSelection(t *testing.T) {
	cases := []struct{ objective, wantSub string }{
		{"Assess the customer API", "discover API endpoints"},
		{"Test the billing web portal", "fingerprint the web surface"},
		{"Review Active Directory exposure", "enumerate the directory"},
		{"Map the internal network infrastructure", "enumerate live hosts"},
		{"Enumerate external subdomains", "enumerate DNS and subdomains"},
		{"Measure autonomous detection against a planted set", "discover the in-scope surface"},
	}
	for _, tc := range cases {
		g := Decompose([]string{tc.objective})
		var found bool
		for _, k := range g.Children("G1") {
			if k.Title == tc.wantSub {
				found = true
			}
		}
		if !found {
			var got []string
			for _, k := range g.Children("G1") {
				got = append(got, k.Title)
			}
			t.Fatalf("%q should expand to include %q, got %v", tc.objective, tc.wantSub, got)
		}
	}
}

// TestKeywordsMatchOnWordBoundaries stops "rapid" from being an API objective.
func TestKeywordsMatchOnWordBoundaries(t *testing.T) {
	if containsWord("rapid assessment", "api") {
		t.Fatal("'rapid' must not match the api keyword")
	}
	if !containsWord("assess the api", "api") {
		t.Fatal("'the api' must match the api keyword")
	}
	if containsWord("whatever happens", "app") {
		t.Fatal("'happens' must not match the app keyword")
	}
}

func TestDecomposeIsDeterministic(t *testing.T) {
	objs := []string{"Assess the API", "Map the network", ""}
	a, b := Decompose(objs), Decompose(objs)
	if len(a.Goals) != len(b.Goals) || len(a.Goals) == 0 {
		t.Fatalf("decomposition is not stable: %d vs %d nodes", len(a.Goals), len(b.Goals))
	}
	for i := range a.Goals {
		if a.Goals[i].ID != b.Goals[i].ID || a.Goals[i].Title != b.Goals[i].Title {
			t.Fatalf("node %d differs between identical decompositions", i)
		}
	}
	if len(a.Roots()) != 2 {
		t.Fatalf("an empty objective must be skipped, not given a root: %d roots", len(a.Roots()))
	}
}

// TestManualGoalIsNeverAutoMet protects the one thing the engine must not claim
// to have done: the human's sign-off on the deliverable.
func TestManualGoalIsNeverAutoMet(t *testing.T) {
	g := Decompose([]string{"Measure something generic"})
	st := state.New()
	st.AddAsset(&state.Asset{ID: "h", Type: "host", Value: "127.0.0.1"})
	st.AddCoverage(state.CoverageAnchor{AssetRef: "h", Kind: state.CoverageAction, Ref: "httpprobe"})
	st.AddFinding(state.Finding{ID: "F", Title: "t", Target: "h", Tool: "httpprobe"})
	g.Reconcile(st)
	var manual *Goal
	for i := range g.Goals {
		if g.Goals[i].Status == GoalManual {
			manual = &g.Goals[i]
		}
	}
	if manual == nil {
		t.Fatal("the generic template should carry a human-owned goal")
	}
	if g.AllMet() {
		t.Fatal("a tree with an unclosed manual goal must not report all goals met")
	}
	if !g.SetStatus(manual.ID, GoalMet, "operator reviewed") {
		t.Fatal("SetStatus should close a known goal")
	}
	g.Reconcile(st)
	if !g.AllMet() {
		t.Fatalf("after the human closed the manual goal every leaf is terminal: %+v", g.Goals)
	}
}

// TestEmptyTreeIsNotGoalsMet — a run with no stated objectives has not achieved
// them, so it must not be able to claim the one complete ending.
func TestEmptyTreeIsNotGoalsMet(t *testing.T) {
	if (&GoalTree{}).AllMet() {
		t.Fatal("an empty goal tree must not report all goals met")
	}
	var nilTree *GoalTree
	if nilTree.AllMet() {
		t.Fatal("a nil goal tree must not report all goals met")
	}
	if nilTree.Len() != 0 || nilTree.Roots() != nil {
		t.Fatal("a nil tree must be safe to query")
	}
}

// TestLabEngagementShowsAGoalTree is B2's done-when against the real benchmark
// engagement file, not a fixture invented for the test.
func TestLabEngagementShowsAGoalTree(t *testing.T) {
	eng, err := engagement.Load("../../proving-ground/lab-northwind.engagement.yaml")
	if err != nil {
		t.Skipf("lab engagement not readable here: %v", err)
	}
	s, err := NewSession(eng, Budget{})
	if err != nil {
		t.Fatal(err)
	}
	if s.Goals.Len() == 0 {
		t.Fatal("the lab engagement states objectives, so the session must carry a goal tree")
	}
	if len(s.Goals.Roots()) != len(eng.Objectives) {
		t.Fatalf("every stated objective needs a root: %d roots for %d objectives",
			len(s.Goals.Roots()), len(eng.Objectives))
	}
	rendered := RenderGoals(s.Goals)
	if !strings.Contains(rendered, "Goal completion:") {
		t.Fatalf("the goal section must report completion:\n%s", rendered)
	}
	for _, c := range s.Goals.PerGoalCompletion() {
		if c.Total == 0 {
			t.Fatalf("objective %q decomposed into nothing countable", c.Title)
		}
		t.Logf("per-goal: %s", c)
	}
	t.Logf("lab goal tree (%d nodes):\n%s", s.Goals.Len(), rendered)
}

func TestGoalStatusesAreClosed(t *testing.T) {
	seen := map[GoalStatus]bool{}
	for _, s := range AllGoalStatuses() {
		if seen[s] {
			t.Fatalf("duplicate status %q", s)
		}
		seen[s] = true
	}
	// Every status a decomposition or a reconcile can produce must be in the set.
	g := Decompose([]string{"Assess the API", "Measure something generic"})
	g.Reconcile(state.New())
	for _, n := range g.Goals {
		if !seen[n.Status] {
			t.Fatalf("goal %q carries status %q, which is not in AllGoalStatuses", n.ID, n.Status)
		}
	}
}
