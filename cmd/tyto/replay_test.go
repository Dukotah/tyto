package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/audit"
	"github.com/dukotah/tyto/internal/core"
	"github.com/dukotah/tyto/internal/state"
)

// writeReplayFixture writes a small hash-chained event log and returns its path.
func writeReplayFixture(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	alog, closer, err := audit.Open(path)
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	c := core.New(alog, core.Options{Actor: "test", Engagement: "cli-lab"})
	st := state.New()
	if _, err := c.ObserveAsset(st, state.Asset{ID: "h1", Type: "host", Value: "127.0.0.1", FoundBy: "nmap"}); err != nil {
		t.Fatalf("asset: %v", err)
	}
	if _, err := c.ObserveFinding(st, state.Finding{
		ID: "F-1", Title: "directory listing", Severity: state.SeverityLow,
		Target: "http://127.0.0.1/files/", Tool: "webcheck", Validated: true,
	}); err != nil {
		t.Fatalf("finding: %v", err)
	}
	if err := closer(); err != nil {
		t.Fatalf("close: %v", err)
	}
	return path
}

func runReplay(t *testing.T, args ...string) (string, error) {
	t.Helper()
	cmd := newReplayCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

func TestReplayCmdRebuildsTheWorldModel(t *testing.T) {
	path := writeReplayFixture(t)
	out, err := runReplay(t, path)
	if err != nil {
		t.Fatalf("replay: %v\n%s", err, out)
	}
	for _, want := range []string{"replayed 2 event(s)", "127.0.0.1", "directory listing", "assets 1", "findings 1"} {
		if !strings.Contains(out, want) {
			t.Errorf("replay output missing %q:\n%s", want, out)
		}
	}
}

// TestReplayCmdRefusesABrokenChain is the point of verifying first: a log that
// cannot prove its own integrity must not be quietly projected into a world
// model an operator would then act on.
func TestReplayCmdRefusesABrokenChain(t *testing.T) {
	path := writeReplayFixture(t)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	tampered := strings.Replace(string(raw), "directory listing", "directory listinG", 1)
	if tampered == string(raw) {
		t.Fatal("could not find the record to tamper with")
	}
	bad := filepath.Join(t.TempDir(), "tampered.jsonl")
	if err := os.WriteFile(bad, []byte(tampered), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	if _, err := runReplay(t, bad); err == nil {
		t.Fatal("a broken chain must stop the replay")
	} else if !errors.Is(err, core.ErrBrokenChain) {
		t.Fatalf("want ErrBrokenChain, got %v", err)
	}

	// --no-verify is the forensic escape hatch and must still work.
	out, err := runReplay(t, "--no-verify", bad)
	if err != nil {
		t.Fatalf("--no-verify replay: %v\n%s", err, out)
	}
	if !strings.Contains(out, "directory listinG") {
		t.Errorf("--no-verify should project the log as written:\n%s", out)
	}
}

func TestReplayCmdOnALogWithNoCoreEvents(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.jsonl")
	alog, closer, err := audit.Open(path)
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	if err := alog.Record("info", map[string]any{"event": "engagement_start"}); err != nil {
		t.Fatalf("record: %v", err)
	}
	if err := closer(); err != nil {
		t.Fatalf("close: %v", err)
	}
	out, err := runReplay(t, path)
	if err != nil {
		t.Fatalf("replay: %v\n%s", err, out)
	}
	if !strings.Contains(out, "no core events") {
		t.Errorf("a pre-core log should say so plainly:\n%s", out)
	}
}

// TestReplayCmdIsRegistered keeps the subcommand reachable from the root tree.
func TestReplayCmdIsRegistered(t *testing.T) {
	for _, c := range newRootCmd().Commands() {
		if c.Name() == "replay" {
			return
		}
	}
	t.Fatal("tyto replay is not registered on the root command")
}
