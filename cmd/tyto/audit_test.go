package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/audit"
)

// writeTestChain writes a small chained audit log and returns its path.
func writeTestChain(t *testing.T, n int) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	log, closer, err := audit.Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	for i := 0; i < n; i++ {
		if err := log.Record("action", map[string]any{"i": i}); err != nil {
			t.Fatalf("record: %v", err)
		}
	}
	if err := closer(); err != nil {
		t.Fatalf("close: %v", err)
	}
	return path
}

func runTyto(t *testing.T, args ...string) (string, error) {
	t.Helper()
	cmd := newRootCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

// TestAuditVerifyCommandOnIntactLog: the command exists, is reachable from the
// root, and exits 0 on a good chain.
func TestAuditVerifyCommandOnIntactLog(t *testing.T) {
	path := writeTestChain(t, 5)
	out, err := runTyto(t, "audit", "verify", path)
	if err != nil {
		t.Fatalf("verify of an intact log failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "chain intact") {
		t.Errorf("output does not confirm the chain: %q", out)
	}
	if !strings.Contains(out, "head ") {
		t.Errorf("output does not print the chain head: %q", out)
	}
}

// TestAuditVerifyCommandFailsAndNamesTheRecord: a tampered log must make the
// command fail, and the failure must say which record.
func TestAuditVerifyCommandFailsAndNamesTheRecord(t *testing.T) {
	path := writeTestChain(t, 6)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	var e audit.Entry
	if err := json.Unmarshal([]byte(lines[3]), &e); err != nil {
		t.Fatal(err)
	}
	e.Data["i"] = 999
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	lines[3] = string(b)
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	out, err := runTyto(t, "audit", "verify", path)
	if err == nil {
		t.Fatalf("a tampered log verified successfully:\n%s", out)
	}
	if !errors.Is(err, audit.ErrBrokenChain) {
		t.Errorf("error is not a broken-chain sentinel: %v", err)
	}
	if !strings.Contains(out, "CHAIN BROKEN") {
		t.Errorf("output does not lead with the verdict: %q", out)
	}
	if !strings.Contains(out, "record seq 3") {
		t.Errorf("output does not localise the tamper to seq 3: %q", out)
	}
}

func TestAuditVerifyJSONOutput(t *testing.T) {
	path := writeTestChain(t, 3)
	out, err := runTyto(t, "audit", "verify", "--json", path)
	if err != nil {
		t.Fatalf("verify: %v\n%s", err, out)
	}
	var res audit.Result
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("--json did not emit parseable JSON: %v\n%s", err, out)
	}
	if res.Records != 3 || !res.OK() {
		t.Errorf("unexpected verdict: %+v", res)
	}
}

func TestAuditExportCommand(t *testing.T) {
	path := writeTestChain(t, 4)
	dir := filepath.Join(t.TempDir(), "bundle")
	out, err := runTyto(t, "audit", "export", path, "--out", dir)
	if err != nil {
		t.Fatalf("export: %v\n%s", err, out)
	}
	for _, name := range []string{"audit.jsonl", "VERIFY.md", "verify.json"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("bundle is missing %s: %v", name, err)
		}
	}
	if !strings.Contains(out, "head hash") {
		t.Errorf("export does not tell the operator to record the head hash: %q", out)
	}

	// --out is required: silently writing a client deliverable into the cwd
	// would be the wrong default.
	if _, err := runTyto(t, "audit", "export", path); err == nil {
		t.Error("export without --out succeeded")
	}
}
