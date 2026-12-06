package chain

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// LoadBytes exists for the agent-driven door: a model composes a chain in its
// own context and there is no file anywhere. The bare-array form is the one it
// will actually send, because an id and name it had to invent to satisfy the
// parser would be noise in the ledger.
func TestLoadBytesAcceptsBareStagesAndFillsIdentity(t *testing.T) {
	c, err := LoadBytes("inline", "CH-INLINE-7", "composed in conversation", []byte(`[
      {"id":"s1","action":{"tool":"httpprobe","target":"http://127.0.0.1:8080"},
       "gains":[{"kind":"enumerate"}]}
    ]`))
	if err != nil {
		t.Fatalf("LoadBytes: %v", err)
	}
	if c.ID != "CH-INLINE-7" || c.Name != "composed in conversation" {
		t.Errorf("identity not applied: id=%q name=%q", c.ID, c.Name)
	}
	if len(c.Stages) != 1 || c.Stages[0].Status != StatusPending {
		t.Errorf("stages = %+v", c.Stages)
	}
	if c.MaxDepth != MaxDepth() {
		t.Errorf("max depth = %d, want %d", c.MaxDepth, MaxDepth())
	}
	if c.Carried == nil {
		t.Error("carried state map is nil: the executor would have to create it, and " +
			"a caller that reads it before the run would panic")
	}
	if c.CreatedAt.IsZero() {
		t.Error("no creation time, so the record cannot say when the chain was composed")
	}
}

// A chain document that names itself keeps its own identity: that identity is
// what the audit log and the ledger attribute every stage to, so a caller's
// suggestion must not be able to rewrite it.
func TestLoadBytesDoesNotOverrideADocumentsOwnIdentity(t *testing.T) {
	c, err := LoadBytes("inline", "CH-CALLER", "caller's name", []byte(`{
      "id":"CH-DOCUMENT","name":"the document's own name",
      "stages":[{"id":"s1","action":{"tool":"httpprobe","target":"http://127.0.0.1:8080"}}]
    }`))
	if err != nil {
		t.Fatalf("LoadBytes: %v", err)
	}
	if c.ID != "CH-DOCUMENT" || c.Name != "the document's own name" {
		t.Errorf("the caller overwrote the document: id=%q name=%q", c.ID, c.Name)
	}
}

// Everything that would blow up mid-run is refused at the boundary instead.
func TestLoadBytesFailsClosedOnAChainThatCannotRun(t *testing.T) {
	cases := map[string]string{
		"empty":                "",
		"not json":             "{{{",
		"no stages":            `{"id":"CH-1","stages":[]}`,
		"stage with no id":     `{"id":"CH-1","stages":[{"action":{"tool":"httpprobe","target":"x"}}]}`,
		"stage with no target": `{"id":"CH-1","stages":[{"id":"s1","action":{"tool":"httpprobe"}}]}`,
		"unknown kind":         `{"id":"CH-1","stages":[{"id":"s1","action":{"tool":"httpprobe","target":"x"},"gains":[{"kind":"root_everywhere"}]}]}`,
		"bad proof regexp":     `{"id":"CH-1","stages":[{"id":"s1","action":{"tool":"httpprobe","target":"x"},"proof":"("}]}`,
		"bad carry regexp":     `{"id":"CH-1","stages":[{"id":"s1","action":{"tool":"httpprobe","target":"x"},"carries":[{"name":"t","pattern":"("}]}]}`,
		"duplicate stage ids":  `{"id":"CH-1","stages":[{"id":"s1","action":{"tool":"httpprobe","target":"x"}},{"id":"s1","action":{"tool":"httpprobe","target":"x"}}]}`,
	}
	for name, body := range cases {
		if _, err := LoadBytes("inline", "CH-X", "", []byte(body)); err == nil {
			t.Errorf("%s: accepted a chain that cannot run", name)
		}
	}
}

// Discover is what `tyto chain list` reads. An operator who cannot list the
// chains cannot run one, and a chain they wrote and cannot see is worse than
// one they can see is broken — so a chain that fails validation is LISTED with
// its reason, while somebody else's JSON is left alone.
func TestDiscoverListsChainsAndNamesTheBrokenOnes(t *testing.T) {
	dir := t.TempDir()
	good := New("CH-GOOD-1", "two tools, one ladder",
		&Stage{ID: "s1", Action: StageAction{Tool: "httpprobe", Target: "http://127.0.0.1:8080"},
			Gains: []Capability{{Kind: KindEnumerate}}},
		&Stage{ID: "s2", Requires: []Requirement{{Kind: KindEnumerate}},
			Action: StageAction{Tool: "secretscan", Target: "http://127.0.0.1:8080"}})
	if err := good.Save(filepath.Join(dir, "good.json")); err != nil {
		t.Fatal(err)
	}
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("broken.json", `{"id":"CH-BROKEN","stages":[{"id":"s1","action":{"tool":"httpprobe","target":"x"},"gains":[{"kind":"no_such_kind"}]}]}`)
	write("somebody-elses.json", `{"hosts":["a","b"],"note":"not a chain"}`)
	write("notes.txt", "also not a chain")

	ls, err := Discover(dir)
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if len(ls) != 2 {
		t.Fatalf("listed %d file(s), want 2 (the good chain and the broken one): %+v", len(ls), ls)
	}
	// Sorted by path, so broken.json comes first.
	if ls[0].Err == "" || !strings.Contains(ls[0].Err, "no_such_kind") {
		t.Errorf("the broken chain was listed without its reason: %+v", ls[0])
	}
	g := ls[1]
	if g.ID != "CH-GOOD-1" || g.Stages != 2 {
		t.Errorf("good chain summarized wrong: %+v", g)
	}
	if strings.Join(g.Tools, ",") != "httpprobe,secretscan" {
		t.Errorf("tools = %v, want the dispatch order httpprobe, secretscan", g.Tools)
	}
}

func TestDiscoverOnAMissingDirectoryIsAnError(t *testing.T) {
	if _, err := Discover(filepath.Join(t.TempDir(), "nope")); err == nil {
		t.Error("Discover invented a directory: an operator pointing at the wrong " +
			"path must be told so, not handed an empty list")
	}
}
