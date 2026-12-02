package main

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/planner/llm"
)

// findCheck returns the named check from the evaluated report, across all sections.
func findCheck(secs []section, name string) (check, bool) {
	for _, s := range secs {
		for _, c := range s.checks {
			if c.name == name {
				return c, true
			}
		}
	}
	return check{}, false
}

func TestEvaluate_CoreAlwaysOK(t *testing.T) {
	secs := evaluate(doctorEnv{version: "tyto test", pulledModels: map[string]bool{}, arsenal: map[string]string{}})
	for _, name := range []string{"tyto binary", "detection templates"} {
		c, ok := findCheck(secs, name)
		if !ok {
			t.Fatalf("missing core check %q", name)
		}
		if c.status != statusOK {
			t.Errorf("core check %q = %v, want statusOK", name, c.status)
		}
	}
}

func TestEvaluate_OllamaMissingIsFixable(t *testing.T) {
	secs := evaluate(doctorEnv{
		ollamaBin:    "",
		ollamaURL:    "http://localhost:11434",
		pulledModels: map[string]bool{},
		arsenal:      map[string]string{},
		recommended:  llm.ModelChoice{Model: "qwen3:14b", Reason: "16GB tier"},
	})
	c, ok := findCheck(secs, "ollama")
	if !ok || c.status != statusMissing {
		t.Fatalf("ollama check = %+v, ok=%v; want statusMissing", c, ok)
	}
	if c.fix == "" {
		t.Error("a missing dependency must carry a fix")
	}
}

func TestEvaluate_RecommendedModelPulled(t *testing.T) {
	secs := evaluate(doctorEnv{
		ollamaBin:    "/usr/bin/ollama",
		ollamaUp:     true,
		ollamaURL:    "http://localhost:11434",
		pulledModels: map[string]bool{"qwen3:14b": true},
		recommended:  llm.ModelChoice{Model: "qwen3:14b", Reason: "16GB tier"},
		arsenal:      map[string]string{},
	})
	c, ok := findCheck(secs, "recommended model")
	if !ok || c.status != statusOK {
		t.Fatalf("recommended model = %+v, ok=%v; want statusOK", c, ok)
	}
}

func TestEvaluate_OtherModelPresentIsWarnNotMissing(t *testing.T) {
	secs := evaluate(doctorEnv{
		ollamaUp:     true,
		ollamaURL:    "http://localhost:11434",
		pulledModels: map[string]bool{"llama3:8b": true},
		recommended:  llm.ModelChoice{Model: "qwen3:14b", Reason: "16GB tier"},
		arsenal:      map[string]string{},
	})
	c, _ := findCheck(secs, "recommended model")
	if c.status != statusWarn {
		t.Errorf("with another model present, recommended model = %v, want statusWarn", c.status)
	}
}

func TestModelPulled_TolerantMatch(t *testing.T) {
	cases := []struct {
		pulled map[string]bool
		want   string
		ok     bool
	}{
		{map[string]bool{"qwen3:14b": true}, "qwen3:14b", true},
		{map[string]bool{"qwen3:14b:latest": false, "qwen3:latest": true}, "qwen3:14b", true},
		{map[string]bool{"qwen3": true}, "qwen3:14b", true},
		{map[string]bool{"llama3:8b": true}, "qwen3:14b", false},
		{map[string]bool{}, "qwen3:8b", false},
	}
	for _, tc := range cases {
		if got := modelPulled(tc.pulled, tc.want); got != tc.ok {
			t.Errorf("modelPulled(%v, %q) = %v, want %v", tc.pulled, tc.want, got, tc.ok)
		}
	}
}

func TestEvaluate_ArsenalFoundVsMissing(t *testing.T) {
	secs := evaluate(doctorEnv{
		pulledModels: map[string]bool{},
		arsenal:      map[string]string{"nmap": "/usr/bin/nmap"},
		recommended:  llm.ModelChoice{Model: "qwen3:8b"},
	})
	if c, _ := findCheck(secs, "nmap"); c.status != statusOK {
		t.Errorf("present tool nmap = %v, want statusOK", c.status)
	}
	// An absent optional tool is INFO, never a hard failure — tyto runs without it.
	if c, _ := findCheck(secs, "nuclei"); c.status != statusInfo {
		t.Errorf("absent optional tool nuclei = %v, want statusInfo", c.status)
	}
}

func TestRenderDoctor_IncludesNextSteps(t *testing.T) {
	var buf bytes.Buffer
	env := doctorEnv{pulledModels: map[string]bool{}, arsenal: map[string]string{}}
	renderDoctor(&buf, evaluate(env), demoEngagementPath)
	out := buf.String()
	for _, want := range []string{"tyto doctor", "--dry-run", "What you can do right now", demoEngagementPath} {
		if !strings.Contains(out, want) {
			t.Errorf("render missing %q\n---\n%s", want, out)
		}
	}
}

// With no engagement on disk, doctor must not print a run command naming a file
// that is not there — that was the old first-run dead end.
func TestRenderDoctor_NoEngagementPrintsNoRunCommand(t *testing.T) {
	var buf bytes.Buffer
	renderDoctor(&buf, evaluate(doctorEnv{pulledModels: map[string]bool{}, arsenal: map[string]string{}}), "")
	out := buf.String()
	if strings.Contains(out, "--planner scripted") {
		t.Errorf("render offered a scripted run with no engagement on disk\n---\n%s", out)
	}
	if !strings.Contains(out, "demo engagement") {
		t.Errorf("render should point at the demo engagement check\n---\n%s", out)
	}
}

// The Go PATH trap: a go binary in /usr/local/go/bin but not on PATH cost several
// operators ~20 minutes each. doctor must name the exact export line.
func TestEvaluate_GoOffPathNamesTheExportFix(t *testing.T) {
	secs := evaluate(doctorEnv{
		pulledModels: map[string]bool{}, arsenal: map[string]string{},
		goStashed: "/usr/local/go/bin/go",
	})
	c, ok := findCheck(secs, "go")
	if !ok {
		t.Fatal("no go check")
	}
	if c.status != statusWarn {
		t.Errorf("go off PATH = %v, want statusWarn", c.status)
	}
	if !strings.Contains(c.fix, "export PATH=$PATH:/usr/local/go/bin") {
		t.Errorf("fix must name the export line, got %q", c.fix)
	}
}

func TestEvaluate_GoOnPathIsOK(t *testing.T) {
	secs := evaluate(doctorEnv{
		pulledModels: map[string]bool{}, arsenal: map[string]string{},
		goBin: "/usr/local/go/bin/go", goVersion: "go version go1.24.0 linux/amd64",
	})
	if c, _ := findCheck(secs, "go"); c.status != statusOK {
		t.Errorf("go on PATH = %v, want statusOK", c.status)
	}
}

// Totality: the adapter count doctor reports must be the registry's real size,
// derived from the registry itself. A hardcoded number here would let an adapter
// be added or lost without doctor noticing.
func TestEvaluate_AdapterCountIsDerivedFromTheRegistry(t *testing.T) {
	want := len(defaultRegistry().Names())
	if want == 0 {
		t.Fatal("default registry is empty; the binary cannot act")
	}
	secs := evaluate(doctorEnv{
		pulledModels: map[string]bool{}, arsenal: map[string]string{}, adapters: want,
	})
	c, ok := findCheck(secs, "tool adapters")
	if !ok {
		t.Fatal("no tool adapters check")
	}
	if c.status != statusOK {
		t.Errorf("tool adapters = %v, want statusOK", c.status)
	}
	if !strings.Contains(c.detail, fmt.Sprintf("%d registered", want)) {
		t.Errorf("detail %q does not report the registry size %d", c.detail, want)
	}
	// And a zero registry must be loud, not silently "ok".
	zero := evaluate(doctorEnv{pulledModels: map[string]bool{}, arsenal: map[string]string{}, adapters: 0})
	if c, _ := findCheck(zero, "tool adapters"); c.status != statusMissing {
		t.Errorf("empty registry = %v, want statusMissing", c.status)
	}
}

// gather() is the only part of doctor that touches the host. It must stay
// read-only and non-fatal: no engagement, no target, no error return.
func TestGather_IsReadOnlyAndProbesTheRealHost(t *testing.T) {
	// Point the ollama probe at a closed port so the test never needs a daemon.
	env := gather(context.Background(), "http://127.0.0.1:1")
	if env.ollamaUp {
		t.Error("probe claimed a daemon on a closed port")
	}
	if env.adapters == 0 {
		t.Error("gather should have counted the default registry")
	}
	if !env.sqliteOK {
		t.Errorf("sqlite probe failed on this host: %s", env.sqliteErr)
	}
	// evaluate must be total over whatever gather produced.
	if len(evaluate(env)) == 0 {
		t.Error("evaluate produced no sections")
	}
}

func TestEvaluate_SQLiteFailureIsWarnWithAFix(t *testing.T) {
	secs := evaluate(doctorEnv{
		pulledModels: map[string]bool{}, arsenal: map[string]string{},
		sqliteOK: false, sqliteErr: "disk is read-only",
	})
	c, ok := findCheck(secs, "sqlite store")
	if !ok || c.status != statusWarn || c.fix == "" {
		t.Errorf("sqlite failure = %+v, ok=%v; want statusWarn with a fix", c, ok)
	}
}

func TestEvaluate_DemoEngagementFixtureFallbackIsInfoNotMissing(t *testing.T) {
	secs := evaluate(doctorEnv{
		pulledModels: map[string]bool{}, arsenal: map[string]string{},
		demoEngage: demoFixturePath, demoFixture: demoFixturePath,
	})
	c, ok := findCheck(secs, "demo engagement")
	if !ok || c.status != statusInfo {
		t.Fatalf("fixture fallback = %+v, ok=%v; want statusInfo", c, ok)
	}
	if !strings.Contains(c.fix, demoEngagementPath) {
		t.Errorf("fix should offer a copy to %s, got %q", demoEngagementPath, c.fix)
	}
}

// Every non-OK check must carry a fix or a reason the operator can act on: the
// whole point of doctor is that it never leaves you guessing. statusInfo lines
// that are purely informational ("not configured, needs nothing") are exempt
// only when their detail already explains the no-op.
func TestEvaluate_EveryWarnOrMissingCheckCarriesAFix(t *testing.T) {
	env := doctorEnv{pulledModels: map[string]bool{}, arsenal: map[string]string{}}
	for _, s := range evaluate(env) {
		for _, c := range s.checks {
			if (c.status == statusWarn || c.status == statusMissing) && c.fix == "" {
				t.Errorf("section %q check %q is %v with no fix", s.title, c.name, c.status)
			}
		}
	}
}
