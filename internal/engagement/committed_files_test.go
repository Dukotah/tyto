package engagement

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestEveryCommittedEngagementFileLoads exists because engagement.template.yaml
// — the file the README and the onramp tell an operator to copy — shipped with
// `mode: client-signed`, which is not a mode. The loader's valid set is
// "client-grant" or "self-attested", so the template every new engagement
// starts from refused to load. Nothing caught it because nothing ever loaded
// it: the example and template files were documentation as far as the test
// suite was concerned.
//
// The set is derived from `git ls-files` rather than written down here, because
// a hardcoded list of files is not a totality test — a newly committed
// engagement file would be absent from the list and pass blind. Untracked local
// engagement files are deliberately NOT checked: an operator's own in-progress
// engagement is not this suite's business.
func TestEveryCommittedEngagementFileLoads(t *testing.T) {
	root := filepath.Join("..", "..")
	out, err := exec.Command("git", "-C", root, "ls-files", "-z").Output()
	if err != nil {
		t.Skipf("git not available, cannot enumerate committed files: %v", err)
	}
	var checked int
	for _, rel := range strings.Split(string(out), "\x00") {
		if rel == "" {
			continue
		}
		base := filepath.Base(rel)
		isEngagement := strings.HasSuffix(base, ".engagement.yaml") ||
			base == "engagement.template.yaml" ||
			base == "engagement.example.yaml"
		if !isEngagement {
			continue
		}
		checked++
		path := filepath.Join(root, rel)
		if _, err := Load(path); err != nil {
			t.Errorf("committed engagement file %s does not load: %v\n"+
				"a file in the repository that an operator is meant to copy or run must load", rel, err)
		}
	}
	// A glob that matches nothing would pass silently, which is the failure
	// mode this test is itself guarding against.
	if checked < 5 {
		t.Fatalf("only %d committed engagement file(s) found; the enumeration is broken, "+
			"so this test proved nothing", checked)
	}
	t.Logf("%d committed engagement file(s) loaded", checked)
}
