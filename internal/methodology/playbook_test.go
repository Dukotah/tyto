package methodology

import (
	"strings"
	"testing"
)

// A10 requires at least six class playbooks, each small enough to pull mid-run.
const (
	minPlaybooks       = 6
	playbookTokenLimit = 2000
)

// estTokens is the four-characters-per-token approximation; estTokensWords is
// the more conservative word-based one. A playbook must fit the limit under
// BOTH, so the budget claim does not depend on a favourable estimator.
func estTokens(s string) int      { return (len(s) + 3) / 4 }
func estTokensWords(s string) int { return int(float64(len(strings.Fields(s))) * 1.4) }

func TestPlaybooksExistAndFitTheBudget(t *testing.T) {
	ps := Playbooks()
	if len(ps) < minPlaybooks {
		t.Fatalf("A10 requires >= %d playbooks, have %d", minPlaybooks, len(ps))
	}
	seen := map[string]bool{}
	for _, p := range ps {
		if p.Slug == "" || p.Title == "" || p.Summary == "" {
			t.Errorf("playbook %+v is missing slug/title/summary", p)
		}
		if seen[p.Slug] {
			t.Errorf("duplicate playbook slug %q", p.Slug)
		}
		seen[p.Slug] = true
		if !strings.HasPrefix(p.Body, "# ") {
			t.Errorf("playbook %q should open with a markdown H1, got %q", p.Slug, firstLine(p.Body))
		}
		c, w := estTokens(p.Body), estTokensWords(p.Body)
		if c > playbookTokenLimit || w > playbookTokenLimit {
			t.Errorf("playbook %q is %d/%d est. tokens (chars/words), over the %d budget", p.Slug, c, w, playbookTokenLimit)
		}
		t.Logf("playbook %-14s %5d bytes  ~%4d tokens (chars/4)  ~%4d tokens (words)", p.Slug, len(p.Body), c, w)
	}
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func TestPlaybookBySlug(t *testing.T) {
	for _, p := range Playbooks() {
		got, ok := PlaybookBySlug(p.Slug)
		if !ok || got.Body != p.Body {
			t.Errorf("PlaybookBySlug(%q) did not round-trip", p.Slug)
		}
	}
	if _, ok := PlaybookBySlug("no-such-playbook"); ok {
		t.Error("an unknown slug should not resolve")
	}
}

// Totality, derived from the catalog: every technique in the catalog lands in
// exactly one phase, so a phase resource cannot silently omit part of the
// methodology. The total is read from All(), never hardcoded.
func TestPhasesCoverEveryTechnique(t *testing.T) {
	total := 0
	seen := map[string]bool{}
	for _, ph := range Phases() {
		if ph.Name == "" {
			t.Error("a phase has no name")
		}
		for _, tech := range ph.Techniques {
			if seen[tech.ID] {
				t.Errorf("technique %q appears in more than one phase", tech.ID)
			}
			seen[tech.ID] = true
			if tech.Phase != ph.Name && !(tech.Phase == "" && ph.Name == "unphased") {
				t.Errorf("technique %q has phase %q but was grouped under %q", tech.ID, tech.Phase, ph.Name)
			}
		}
		total += len(ph.Techniques)
	}
	if want := len(All()); total != want {
		t.Errorf("phases hold %d techniques, the catalog has %d", total, want)
	}
}

// Each phase renders every one of its techniques, with a tool and a reason.
func TestRenderPhaseIsComplete(t *testing.T) {
	for _, ph := range Phases() {
		md := ph.RenderPhase()
		if estTokens(md) > 4000 {
			t.Errorf("phase %q renders to %d est. tokens, too big to pull mid-run", ph.Name, estTokens(md))
		}
		for _, tech := range ph.Techniques {
			if !strings.Contains(md, tech.Name) {
				t.Errorf("phase %q render omits technique %q", ph.Name, tech.Name)
			}
			if tech.Tool != "" && !strings.Contains(md, tech.Tool) {
				t.Errorf("phase %q render omits tool %q for technique %q", ph.Name, tech.Tool, tech.ID)
			}
		}
		if _, ok := PhaseByName(ph.Name); !ok {
			t.Errorf("PhaseByName(%q) does not resolve a phase Phases() returned", ph.Name)
		}
	}
	if _, ok := PhaseByName("not-a-phase"); ok {
		t.Error("an unknown phase should not resolve")
	}
}
