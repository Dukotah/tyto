package mcpsrv

import (
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/methodology"
)

// A10: at least six playbooks are served as resources, each inside the 2k-token
// budget, plus one resource per methodology phase and the phase index.
func TestResourceManifestServesPlaybooksAndPhases(t *testing.T) {
	man := ResourceManifest()
	wantPlaybooks := len(methodology.Playbooks())
	if wantPlaybooks < 6 {
		t.Fatalf("A10 requires >= 6 playbooks, the methodology has %d", wantPlaybooks)
	}
	// Totality, derived: the manifest must hold exactly one entry per playbook,
	// one per phase, and the index — not a hardcoded total.
	wantTotal := wantPlaybooks + len(methodology.Phases()) + 1
	if len(man) != wantTotal {
		t.Errorf("manifest has %d resources, want %d (%d playbooks + %d phases + index)",
			len(man), wantTotal, wantPlaybooks, len(methodology.Phases()))
	}
	seen := map[string]bool{}
	playbooks := 0
	for _, r := range man {
		uri, _ := r["uri"].(string)
		if uri == "" {
			t.Errorf("resource with no uri: %v", r)
			continue
		}
		if seen[uri] {
			t.Errorf("duplicate resource uri %q", uri)
		}
		seen[uri] = true
		if r["mimeType"] != "text/markdown" {
			t.Errorf("resource %q mimeType = %v", uri, r["mimeType"])
		}
		if r["name"] == "" || r["description"] == "" {
			t.Errorf("resource %q has no name/description", uri)
		}
		body, err := ReadResource(uri)
		if err != nil {
			t.Errorf("resource %q listed but unreadable: %v", uri, err)
			continue
		}
		if !strings.HasPrefix(body, "# ") {
			t.Errorf("resource %q does not open with a markdown H1", uri)
		}
		if tok := (len(body) + 3) / 4; tok > 2000 && strings.HasPrefix(uri, playbookURIPrefix) {
			t.Errorf("playbook resource %q is %d est. tokens, over the 2k budget", uri, tok)
		}
		if strings.HasPrefix(uri, playbookURIPrefix) {
			playbooks++
		}
	}
	if playbooks < 6 {
		t.Errorf("manifest serves %d playbook resources, A10 requires >= 6", playbooks)
	}
	for _, p := range methodology.Playbooks() {
		if !seen[playbookURIPrefix+p.Slug] {
			t.Errorf("playbook %q is not served as a resource", p.Slug)
		}
	}
	for _, ph := range methodology.Phases() {
		if !seen[phaseURIPrefix+ph.Name] {
			t.Errorf("phase %q is not served as a resource", ph.Name)
		}
	}
	t.Logf("A10: %d resources served (%d playbooks + %d phases + index)", len(man), playbooks, len(methodology.Phases()))
}

// Every tool a playbook sends the driver to must actually be armed, or the
// playbook is a dead end. The check is derived from the playbook set and the
// registry, so a renamed adapter breaks the test rather than the driver.
func TestPlaybookToolsAreArmed(t *testing.T) {
	srv := arsenalServer(t)
	for _, p := range methodology.Playbooks() {
		for _, name := range p.Tools {
			if _, ok := srv.reg.Get(name); !ok {
				t.Errorf("playbook %q directs the driver to %q, which is not armed", p.Slug, name)
			}
		}
	}
}

// The resources surface over real JSON-RPC: advertised in initialize, listed,
// read, and a bad URI is an error rather than an empty document.
func TestServeResources(t *testing.T) {
	srv := arsenalServer(t)
	frames := serveLines(t, srv,
		`{"jsonrpc":"2.0","id":1,"method":"initialize"}`,
		`{"jsonrpc":"2.0","id":2,"method":"resources/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"tyto://playbook/authz"}}`,
		`{"jsonrpc":"2.0","id":4,"method":"resources/read","params":{"uri":"tyto://playbook/nope"}}`,
		`{"jsonrpc":"2.0","id":5,"method":"resources/templates/list"}`,
	)
	if len(frames) != 5 {
		t.Fatalf("got %d frames, want 5: %v", len(frames), frames)
	}
	caps := frames[0]["result"].(map[string]any)["capabilities"].(map[string]any)
	if _, ok := caps["resources"]; !ok {
		t.Errorf("initialize must advertise the resources capability, got %v", caps)
	}
	list := frames[1]["result"].(map[string]any)["resources"].([]any)
	if len(list) != len(ResourceManifest()) {
		t.Errorf("resources/list returned %d, want %d", len(list), len(ResourceManifest()))
	}
	contents := frames[2]["result"].(map[string]any)["contents"].([]any)
	if len(contents) != 1 {
		t.Fatalf("resources/read returned %d contents", len(contents))
	}
	c := contents[0].(map[string]any)
	if c["uri"] != "tyto://playbook/authz" || c["mimeType"] != "text/markdown" {
		t.Errorf("read envelope wrong: %v", c)
	}
	if txt, _ := c["text"].(string); !strings.Contains(txt, "authorization and access control") {
		t.Errorf("authz playbook body looks wrong: %.80q", txt)
	}
	if frames[3]["error"] == nil {
		t.Errorf("an unknown resource uri must be a JSON-RPC error, got %v", frames[3])
	} else if code := frames[3]["error"].(map[string]any)["code"].(float64); code != -32602 {
		t.Errorf("unknown-uri error code = %v, want -32602", code)
	}
	if _, ok := frames[4]["result"].(map[string]any)["resourceTemplates"]; !ok {
		t.Errorf("resources/templates/list should return an (empty) list, got %v", frames[4])
	}
}

// Resources are reference text, not a side channel: reading one executes
// nothing and writes no action record.
func TestResourcesAreReadOnly(t *testing.T) {
	probe := probeTool()
	srv, sink := newTestServer(t, probe)
	before := sink.Len()
	for _, r := range ResourceManifest() {
		if _, err := ReadResource(r["uri"].(string)); err != nil {
			t.Fatalf("read %v: %v", r["uri"], err)
		}
	}
	_ = srv
	if probe.called != 0 {
		t.Errorf("reading resources executed a tool %d time(s)", probe.called)
	}
	if sink.Len() != before {
		t.Error("reading a resource wrote to the audit log; a resource is not an action")
	}
}

func TestReadResourceRejectsGarbage(t *testing.T) {
	for _, uri := range []string{"", "tyto://", "file:///etc/passwd", "tyto://methodology/phase/../../etc/passwd", "tyto://playbook/../secrets"} {
		if body, err := ReadResource(uri); err == nil {
			t.Errorf("ReadResource(%q) should fail, returned %d bytes", uri, len(body))
		}
	}
}
