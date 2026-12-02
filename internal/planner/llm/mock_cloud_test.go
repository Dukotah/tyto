package llm

import (
	"encoding/json"
	"strings"
	"testing"
)

// The benchmark's deterministic driver IS the scripted mock. A tool it does not
// name is never dispatched on a scripted run, which is how three planted classes
// read "missing" for three waves. This asserts the cloud tier is in the sweep
// and that every cycle it produces is still well-formed JSON the planner can
// parse.
func TestScriptedMockDispatchesTheCloudTier(t *testing.T) {
	m := NewScriptedMock([]string{"127.0.0.1:8084"})
	if len(m.Responses) == 0 {
		t.Fatal("the scripted mock produced no cycles")
	}
	all := strings.Join(m.Responses, "\n")
	for _, name := range []string{"cloudmeta", "cloudconf"} {
		if !strings.Contains(all, `"tool":"`+name+`"`) {
			t.Errorf("%s is not in the scripted sweep, so a scripted run never dispatches it", name)
		}
	}
	for i, r := range m.Responses {
		var doc struct {
			Actions []struct {
				Tool     string            `json:"tool"`
				Category string            `json:"category"`
				Target   string            `json:"target"`
				Risk     string            `json:"risk"`
				Params   map[string]string `json:"params"`
			} `json:"actions"`
		}
		if err := json.Unmarshal([]byte(r), &doc); err != nil {
			t.Fatalf("cycle %d is not valid planner JSON: %v", i, err)
		}
		if len(doc.Actions) == 0 {
			t.Errorf("cycle %d proposes nothing", i)
		}
		for _, a := range doc.Actions {
			if a.Tool == "" || a.Target == "" || a.Risk == "" {
				t.Errorf("cycle %d has an incomplete action: %+v", i, a)
			}
		}
	}
}
