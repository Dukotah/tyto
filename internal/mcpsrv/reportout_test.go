package mcpsrv

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// An MCP session's result otherwise exists only in the driver's own context:
// the model reads it and it is gone when the process exits. --report-out is
// what lets anything CHECK the result afterwards — a benchmark harness, a
// report pipeline, or an owner who wants the file.
func TestReportOutWritesTheJSONReport(t *testing.T) {
	srv, _ := newTestServer(t)
	out := filepath.Join(t.TempDir(), "mcp-report.json")
	srv.reportPath = out

	text, isErr := srv.renderReport("json")
	if isErr {
		t.Fatalf("renderReport returned an error: %s", text)
	}
	if strings.Contains(text, "could not write") {
		t.Fatalf("report said it could not write: %s", text)
	}

	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("--report-out wrote nothing: %v", err)
	}
	var onDisk, replied map[string]any
	if err := json.Unmarshal(b, &onDisk); err != nil {
		t.Fatalf("the mirrored file is not valid JSON: %v", err)
	}
	if err := json.Unmarshal([]byte(text), &replied); err != nil {
		t.Fatalf("the reply is not valid JSON: %v", err)
	}
	if onDisk["engagement_id"] != replied["engagement_id"] {
		t.Errorf("the file and the reply describe different runs: %v vs %v",
			onDisk["engagement_id"], replied["engagement_id"])
	}
	if _, ok := onDisk["findings"]; !ok {
		t.Error("the mirrored report has no findings key")
	}
	// No stray temp file: a harness globbing the directory must not find one.
	if _, err := os.Stat(out + ".tmp"); err == nil {
		t.Error("the atomic temp file was left behind")
	}
}

// The markdown form is for a human; mirroring it would overwrite the machine
// report with prose.
func TestReportOutIgnoresTheMarkdownForm(t *testing.T) {
	srv, _ := newTestServer(t)
	out := filepath.Join(t.TempDir(), "mcp-report.json")
	srv.reportPath = out

	if _, isErr := srv.renderReport("md"); isErr {
		t.Fatal("markdown render failed")
	}
	if _, err := os.Stat(out); err == nil {
		t.Error("the markdown report was mirrored to --report-out")
	}
}

// Without the flag nothing is written and nothing is appended to the reply.
func TestReportOutUnsetWritesNothing(t *testing.T) {
	srv, _ := newTestServer(t)
	text, isErr := srv.renderReport("json")
	if isErr {
		t.Fatal("renderReport failed")
	}
	if strings.Contains(text, "note:") {
		t.Errorf("a session with no --report-out should say nothing about it: %s", text)
	}
}

// A write that cannot land must not withhold the report: the report is the
// answer to what was asked, and the file is a convenience on top of it.
func TestReportOutFailureStillReturnsTheReport(t *testing.T) {
	srv, _ := newTestServer(t)
	dir := t.TempDir()
	// A directory where a file should be: WriteFile cannot replace it.
	bad := filepath.Join(dir, "report.json")
	if err := os.Mkdir(bad+".tmp", 0o700); err != nil {
		t.Fatal(err)
	}
	srv.reportPath = bad

	text, isErr := srv.renderReport("json")
	if isErr {
		t.Fatalf("a failed mirror must not make the report an error: %s", text)
	}
	if !strings.Contains(text, "note: could not") {
		t.Errorf("the driver was not told the mirror failed: %s", text)
	}
	if !strings.Contains(text, "\"findings\"") {
		t.Error("the report itself was withheld")
	}
}
