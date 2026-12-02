package main

import (
	"sort"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/mcpsrv"
	"github.com/dukotah/tyto/internal/methodology"
	"github.com/dukotah/tyto/internal/planner/llm"
)

// THE DEFECT THIS TEST EXISTS FOR
// ===============================
// An adapter that is registered but dispatched by NOTHING scores zero, finds
// nothing, and breaks no test. It happened: `authmatrix` was built, worked, and
// sat unused for three waves while the three authorization classes it finds were
// written off in the answer key as "expected missing". Nothing was broken. There
// was simply no path from any planner, any playbook or any benchmark run to the
// tool, and the only way to notice was to read the registry and the dispatch
// sites side by side and spot the gap.
//
// The golden-file test next door catches a tool being ADDED or RE-CATEGORISED.
// This one catches a tool being UNREACHABLE, which is the more expensive bug
// because the arsenal keeps growing and the number keeps not moving.
//
// Reachability has four doors and a tool needs the right ones:
//
//	findtools  — intent search over the whole arsenal. This is how an MCP-driven
//	             operator finds a tool, and EVERY tool must be reachable here.
//	catalog    — internal/methodology techniques; what Recommend() ranks.
//	playbook   — internal/methodology playbooks; what an MCP operator reads.
//	scripted   — internal/planner/llm NewScriptedMock; what the BENCHMARK runs.
//	             A tool absent here cannot move a benchmark number, ever.

// dispatchExempt are tools deliberately absent from the methodology catalog, the
// playbooks and the scripted sweep. Each entry is a decision, not an oversight,
// and the reason is written down so the next person can disagree with it.
var dispatchExempt = map[string]string{
	"kali": "the arbitrary-command escape hatch. It is not a technique and not a " +
		"step in any playbook: it is what an operator reaches for when the " +
		"arsenal does not cover something, so it is found by intent search and " +
		"nowhere else. Putting it in a playbook would invite a planner to " +
		"shell out instead of using the typed adapter that already exists.",
}

func arsenalDispatch(t *testing.T) (names []string, findable, catalog, playbook, scripted map[string]bool) {
	t.Helper()
	reg := defaultRegistry()
	names = reg.Names()
	sort.Strings(names)

	findable, catalog, playbook, scripted = map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}

	for _, te := range methodology.All() {
		if te.Tool != "" {
			catalog[te.Tool] = true
		}
	}
	for _, pb := range methodology.Playbooks() {
		for _, n := range pb.Tools {
			playbook[n] = true
		}
	}
	// The scripted sweep is what the benchmark's deterministic driver runs. Its
	// responses are JSON action lists, so the tool names are read out of them
	// rather than duplicated here — a sweep that stops naming a tool fails this
	// test instead of quietly dropping it from the score.
	var sw strings.Builder
	for _, r := range llm.NewScriptedMock([]string{"http://127.0.0.1:8080"}).Responses {
		sw.WriteString(r)
	}
	sweep := sw.String()
	for _, n := range names {
		scripted[n] = strings.Contains(sweep, `"tool":"`+n+`"`)
		// A tool must be findable by its OWN NAME as the intent. That is the
		// weakest possible version of "an operator can find this", and it is
		// still enough to catch an adapter with no catalog entry and no
		// synonyms, which is unreachable by any natural-language intent at all.
		for _, m := range mcpsrv.FindTools(reg, n, 8) {
			if m.Name == n {
				findable[n] = true
			}
		}
	}
	return names, findable, catalog, playbook, scripted
}

// Every registered tool must be findable by intent search. This is the MCP
// operator's only door to the arsenal, and tyto's whole premise is that an
// external model drives it.
func TestEveryArmedToolIsFindableByIntent(t *testing.T) {
	names, findable, _, _, _ := arsenalDispatch(t)
	var unreachable []string
	for _, n := range names {
		if !findable[n] {
			unreachable = append(unreachable, n)
		}
	}
	if len(unreachable) > 0 {
		t.Errorf("these armed tools cannot be retrieved by intent search even when "+
			"the intent IS their name, so an MCP-driven operator cannot reach them "+
			"at all: %v\n\nAdd search terms in internal/mcpsrv/findtools.go "+
			"(toolSynonyms) or a methodology technique that names the tool.",
			unreachable)
	}
}

// Every registered tool must be dispatchable by SOMETHING other than a human
// typing its name: a methodology technique, a playbook, or the scripted sweep.
func TestEveryArmedToolIsDispatchedBySomething(t *testing.T) {
	names, _, catalog, playbook, scripted := arsenalDispatch(t)
	var orphans []string
	for _, n := range names {
		if catalog[n] || playbook[n] || scripted[n] {
			continue
		}
		if _, ok := dispatchExempt[n]; ok {
			continue
		}
		orphans = append(orphans, n)
	}
	if len(orphans) > 0 {
		t.Errorf("these armed tools are dispatched by NOTHING — no methodology "+
			"technique, no playbook, and not the scripted sweep: %v\n\n"+
			"A registered adapter nobody dispatches finds nothing and moves no "+
			"number, and no other test notices. This is what kept three "+
			"authorization classes 'missing' for three waves.\n\n"+
			"Fix it in one of:\n"+
			"  internal/methodology/methodology.go  (a Technique naming the tool)\n"+
			"  internal/methodology/playbook.go     (a Playbook listing it)\n"+
			"  internal/planner/llm/mock.go         (the scripted sweep — REQUIRED\n"+
			"                                        if it should move a benchmark\n"+
			"                                        number)\n"+
			"or, if it genuinely belongs to none of them, add it to "+
			"dispatchExempt WITH the reason.", orphans)
	}
}

// An exemption for a tool that is no longer registered is stale documentation
// pretending to be a decision.
func TestNoStaleDispatchExemptions(t *testing.T) {
	names, _, _, _, _ := arsenalDispatch(t)
	armed := map[string]bool{}
	for _, n := range names {
		armed[n] = true
	}
	for n := range dispatchExempt {
		if !armed[n] {
			t.Errorf("dispatchExempt names %q, which is not a registered tool", n)
		}
	}
}

// A tool that only the scripted sweep knows about is reachable by the benchmark
// and invisible to a human operator reading the playbooks. That is backwards:
// the benchmark exists to measure what an operator can do. This is a WARNING,
// not a failure, because it is a judgement call — but it is logged by name so it
// cannot accumulate silently.
func TestScriptedOnlyToolsAreNamed(t *testing.T) {
	names, _, catalog, playbook, scripted := arsenalDispatch(t)
	for _, n := range names {
		if scripted[n] && !catalog[n] && !playbook[n] {
			t.Logf("NOTE: %q is dispatched only by the scripted sweep. The "+
				"benchmark runs it; an operator reading the playbooks will not "+
				"find it. Consider a methodology entry.", n)
		}
	}
}
