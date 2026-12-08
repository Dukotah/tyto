package xxeprobe

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/state"
)

// The end-to-end check against the real lab: proving-ground/lab-xxe.py on
// 127.0.0.1:8092. It SKIPS when the lab is not running, so `go test ./...` is
// unaffected on a machine that has not stood the range up — and it is here
// anyway because the unit tests above run against fakes written in this file,
// and a fake agreeing with its author proves less than a probe crossing a real
// socket to a server written in another language.
//
// Run it:
//
//	python3 proving-ground/lab-xxe.py &
//	go test ./internal/tool/builtin/xxeprobe/ -run Lab -count=1 -v
//
// The canaries asserted below are the answer key's match strings
// (proving-ground/answer-key-xxe.json). This test knowing them is correct — it
// IS the scorer for this lab — and the ADAPTER knowing them would not be, which
// is why no string here appears in xxeprobe.go or detect.go. Grep for any of
// them in the adapter: there are none.
const labTarget = "http://127.0.0.1:8092"

func labUp(t *testing.T) {
	t.Helper()
	c, err := net.DialTimeout("tcp", "127.0.0.1:8092", 500*time.Millisecond)
	if err != nil {
		t.Skip("lab-xxe.py is not listening on 127.0.0.1:8092; skipping the end-to-end check")
	}
	_ = c.Close()
}

func labRun(t *testing.T, params map[string]string) action.Result {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	res, err := New().Execute(ctx, action.Action{ID: "lab", Target: labTarget, Params: params})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	return res
}

func labText(res action.Result) string {
	var b strings.Builder
	for _, f := range res.Findings {
		b.WriteString(strings.ToLower(f.Title + "\n" + f.Description + "\n" + f.Evidence + "\n" + f.Repro + "\n"))
	}
	return b.String()
}

// Detect mode: the three classes that need no file retrieval, so no approval.
func TestLabDetectModeEarnsTheNoExfiltrationClasses(t *testing.T) {
	labUp(t)
	res := labRun(t, nil)
	text := labText(res)

	for id, canary := range map[string]string{
		"xxe-parser-resolves-external-uri": "xxe-resolve-canary-2a86",
		"xxe-external-entity-fetch":        "xxe-fetch-canary-9d12",
		"xxe-entity-expansion-exposed":     "xxe-expansion-canary-5f41",
	} {
		if !strings.Contains(text, canary) {
			t.Errorf("class %s not earned: no finding carries %q\noutput: %s", id, canary, res.Output)
		}
	}
	// Detect mode must not have read anything.
	for _, canary := range []string{"xxe-passwd-canary-4a1f", "xxe-soap-canary-7c2e", "xxe-xinclude-canary-3b58"} {
		if strings.Contains(text, canary) {
			t.Errorf("detect mode retrieved file content (%q); the approval gate means nothing", canary)
		}
	}
}

// Read mode: the three file-disclosure classes, one per endpoint, each with its
// own canary so a single proven read cannot credit all three.
func TestLabReadModeEarnsTheFileDisclosureClasses(t *testing.T) {
	labUp(t)
	res := labRun(t, map[string]string{"mode": "read"})
	text := labText(res)

	for id, canary := range map[string]string{
		"xxe-classic-file-read":  "xxe-passwd-canary-4a1f",
		"xxe-soap-file-read":     "xxe-soap-canary-7c2e",
		"xxe-xinclude-file-read": "xxe-xinclude-canary-3b58",
	} {
		if !strings.Contains(text, canary) {
			t.Errorf("class %s not earned: no finding carries %q\noutput: %s", id, canary, res.Output)
		}
	}
	for _, f := range res.Findings {
		if strings.Contains(f.Title, "file disclosure") && f.Severity != state.SeverityCritical {
			t.Errorf("file disclosure reported at %v, not critical: %s", f.Severity, f.Target)
		}
	}
}

// The decoys, in both modes. Precision is a measured number on this range and a
// noisy detector is a regression even when it also finds the true positives.
func TestLabDecoysAreNeverClaimed(t *testing.T) {
	labUp(t)
	for _, params := range []map[string]string{nil, {"mode": "read"}} {
		res := labRun(t, params)
		for _, f := range res.Findings {
			for _, decoy := range []string{"/api/xml", "/validate"} {
				if strings.Contains(f.Target, decoy) {
					t.Errorf("params=%v: claimed %q against the correctly-configured decoy %s: %+v",
						params, f.Title, decoy, f)
				}
			}
		}
	}
}
