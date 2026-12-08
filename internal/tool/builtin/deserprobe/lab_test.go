package deserprobe

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/state"
	"github.com/dukotah/tyto/internal/tool/builtin/protopollute"
)

// THE INDEPENDENCE TEST.
//
// Every other test in this package imitates a target in Go, in the same binary
// as the adapter, and two of them reuse this package's own PHP reader to decide
// whether a blob is valid. That is defensible (a broken reader makes those tests
// FAIL, not pass) but it is not independent. This one drives the real lab:
// proving-ground/lab-deser.py, a python3 stdlib server with its own PHP-format
// reader, its own Java stream walker and its own prototype simulation, none of
// which shares a line with the Go under test.
//
// It also checks the lab's CANARIES land in the evidence. A canary exists
// nowhere but behind the behaviour it marks, so a canary in a finding is proof
// the adapter reached the behaviour rather than recognising a shape.
//
// It SKIPS when python3 is absent or when 127.0.0.1:8093 is already held,
// because a hermetic suite cannot require either. A skip is visible in the test
// output, which is the honest cost.
func TestAgainstTheRealLab(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available; the lab-backed test cannot run")
	}
	lab, err := filepath.Abs(filepath.Join("..", "..", "..", "..", "proving-ground", "lab-deser.py"))
	if err != nil || !exists(lab) {
		t.Skipf("lab script not found at %s", lab)
	}
	const addr = "127.0.0.1:8093"
	if c, err := net.DialTimeout("tcp", addr, 300*time.Millisecond); err == nil {
		_ = c.Close()
		t.Skipf("%s is already held by another process; not starting a second lab", addr)
	}

	cmd := exec.Command(py, lab)
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Start(); err != nil {
		t.Skipf("could not start the lab: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})
	if !waitFor(addr, 10*time.Second) {
		t.Fatalf("the lab did not come up on %s", addr)
	}
	const base = "http://" + addr

	t.Run("deserialization classes", func(t *testing.T) {
		res, err := New().Execute(context.Background(), action.Action{ID: "L1", Target: base})
		if err != nil {
			t.Fatalf("Execute: %v", err)
		}
		// A canary in the EVIDENCE only proves the probe reached the behaviour.
		// It does not prove the adapter concluded anything, because the evidence
		// is assembled before the verdict is read — so a canary assertion alone
		// stays green with the whole differential deleted. That hole was found
		// by mutation and is why each class below asserts the VERDICT: the
		// severity and the claim-bearing title the class is scored on.
		//
		// The PHP field canary: only emitted when a field the CLIENT changed is
		// read back out of the structure. No crawl can earn it.
		mustClaim(t, res.Findings, "deser-field-canary-9c3d", state.SeverityHigh,
			"Insecure deserialization",
			"the PHP field proof did not reach the lab's field-read behaviour")
		// The PHP error canary: only emitted by the lab's own reader rejecting a
		// malformed structure, with an offset.
		mustClaim(t, res.Findings, "deser-unserialize-canary-4f71", state.SeverityHigh,
			"Insecure deserialization",
			"the length-lie probe did not reach the lab's error oracle")
		// The Java canary: only emitted when the stream framing was walked and
		// found incomplete, which is the malformed-not-absent half.
		mustClaim(t, res.Findings, "deser-java-canary-7b2e", state.SeverityHigh,
			"Insecure deserialization",
			"the truncation probe did not reach the lab's Java stream walker")
		for _, f := range res.Findings {
			if !f.Validated {
				t.Errorf("finding %s is not validated: %s", f.ID, f.Title)
			}
		}
		t.Logf("deserprobe: %d finding(s); %s", len(res.Findings), res.Output)
		for _, f := range res.Findings {
			t.Logf("  [%s] %s", f.Severity, f.Title)
		}
	})

	t.Run("prototype pollution classes", func(t *testing.T) {
		pp := protopollute.New()
		res, err := pp.Execute(context.Background(), action.Action{
			ID: "L2", Target: base + "/api/prefs",
			Params: map[string]string{"reset_path": "/api/prefs/reset"},
		})
		if err != nil {
			t.Fatalf("Execute: %v", err)
		}
		mustClaim(t, res.Findings, "proto-query-canary-5e1b", state.SeverityHigh,
			"Prototype pollution",
			"the query-string bracket vector did not pollute the lab's prototype")
		mustClaim(t, res.Findings, "proto-pollute-canary-3a8f", state.SeverityHigh,
			"Prototype pollution",
			"the JSON body vector did not pollute the lab's prototype")
		t.Logf("protopollute: %d finding(s); %s", len(res.Findings), res.Output)
		for _, f := range res.Findings {
			t.Logf("  [%s] %s", f.Severity, f.Title)
		}
	})

	// The decoys. Each is correct behaviour the lab plants on purpose, and the
	// adapters have to be pointed AT them (a crawler feeds these endpoints in a
	// real run), so they are driven explicitly here.
	t.Run("decoys are not claimed", func(t *testing.T) {
		cases := []struct {
			name   string
			target string
			run    func(string) ([]string, string)
		}{
			{"echo without parsing", base + "/legacy/echo?state=rO0ABXoAAAAFaGVsbG94", deser},
			{"base64 JSON cookie", base + "/settings", deser},
			{"safe merge that echoes", base + "/api/profile", proto},
		}
		for _, c := range cases {
			titles, out := c.run(c.target)
			for _, title := range titles {
				low := strings.ToLower(title)
				for _, claim := range []string{"insecure deserialization", "prototype pollution"} {
					if strings.Contains(low, claim) {
						t.Errorf("%s: the decoy was claimed as %q: %s", c.name, claim, title)
					}
				}
			}
			t.Logf("%s -> %d finding(s); %s", c.name, len(titles), out)
		}
	})
}

func deser(target string) ([]string, string) {
	res, _ := New().Execute(context.Background(), action.Action{ID: "D1", Target: target})
	return titles(res), res.Output
}

func proto(target string) ([]string, string) {
	res, _ := protopollute.New().Execute(context.Background(), action.Action{ID: "D2", Target: target})
	return titles(res), res.Output
}

func titles(res action.Result) []string {
	var out []string
	for _, f := range res.Findings {
		out = append(out, f.Title)
	}
	return out
}

func render(f state.Finding) string {
	b, _ := json.Marshal(f)
	return string(b)
}

// mustClaim is the scored assertion: SOME finding carries the canary AND states
// the verdict the class is credited for — at least the expected severity, and a
// title that makes the claim. Splitting it in two (canary here, severity there)
// is what let a deleted decision pass, so the two are asserted on the SAME
// finding or not at all.
func mustClaim(t *testing.T, fs []state.Finding, canary string, want state.Severity, claim, why string) {
	t.Helper()
	var withCanary []state.Finding
	for _, f := range fs {
		if strings.Contains(render(f), canary) {
			withCanary = append(withCanary, f)
		}
	}
	if len(withCanary) == 0 {
		t.Errorf("%s: canary %q is absent from every finding", why, canary)
		return
	}
	// state.Severity is ordered Info < Low < Medium < High < Critical.
	for _, f := range withCanary {
		if f.Severity >= want && strings.Contains(f.Title, claim) {
			return
		}
	}
	t.Errorf("%s: the canary %q is in the evidence but no finding carrying it reaches [%v] "+
		"with %q in its title — the probe reached the behaviour and the adapter concluded "+
		"nothing from it. Findings carrying the canary:\n%s",
		why, canary, want, claim, titleLines(withCanary))
}

func titleLines(fs []state.Finding) string {
	var b strings.Builder
	for _, f := range fs {
		b.WriteString(fmt.Sprintf("  [%v] %s\n", f.Severity, f.Title))
	}
	return b.String()
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

func waitFor(addr string, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond); err == nil {
			_ = c.Close()
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false
}
