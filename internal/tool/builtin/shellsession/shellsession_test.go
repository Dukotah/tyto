package shellsession

import (
	"context"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/remoteshell"
)

func requirePOSIX(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh")
	}
}

// openLocal gives a tool with one real local shell session named "box" on host
// "localhost". The shell is real: these tests run commands and read what the
// operating system actually printed.
func openLocal(t *testing.T) *Tool {
	t.Helper()
	requirePOSIX(t)
	tl := New()
	t.Cleanup(tl.CloseAll)
	res, err := tl.Execute(context.Background(), action.Action{
		ID: "a1", Tool: "shellsession", Target: "localhost",
		Params: map[string]string{"op": "open", "session": "box", "transport": "local"},
	})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if !res.Success {
		t.Fatalf("open failed: %s", res.Output)
	}
	return tl
}

// TestHostBindingRefusesAnotherTarget is the guard-integrity test. The guard
// ruled on the target of THIS action; a session opened against a different host
// must not be usable to run it, or every command after the first runs under a
// verdict that was never asked for.
func TestHostBindingRefusesAnotherTarget(t *testing.T) {
	tl := openLocal(t)
	res, err := tl.Execute(context.Background(), action.Action{
		ID: "a2", Tool: "shellsession", Target: "10.0.0.5",
		Params: map[string]string{"op": "run", "session": "box", "command": "id"},
	})
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if res.Success {
		t.Fatal("a session bound to localhost ran a command for an action targeting 10.0.0.5")
	}
	if !strings.Contains(res.Err, remoteshell.ErrHostMismatch.Error()) {
		t.Fatalf("wrong refusal: %q", res.Err)
	}
	if strings.Contains(res.Output, "uid=") {
		t.Fatal("the command ran anyway; its output came back")
	}
}

// TestHostBindingAcceptsTheSameHostWrittenDifferently stops the binding from
// being so literal that it breaks honest use: a URL, a host:port and a bare
// host all name the same host.
func TestHostBindingAcceptsTheSameHostWrittenDifferently(t *testing.T) {
	requirePOSIX(t)
	tl := New()
	t.Cleanup(tl.CloseAll)
	if res, err := tl.Execute(context.Background(), action.Action{
		ID: "a1", Target: "127.0.0.1",
		Params: map[string]string{"op": "open", "session": "box", "transport": "local"},
	}); err != nil || !res.Success {
		t.Fatalf("open: %v %s", err, res.Output)
	}
	for _, target := range []string{"127.0.0.1", "127.0.0.1:8081", "http://127.0.0.1:8081/diag"} {
		res, err := tl.Execute(context.Background(), action.Action{
			ID: "a2", Target: target,
			Params: map[string]string{"op": "run", "session": "box", "command": "printf ok"},
		})
		if err != nil || !res.Success {
			t.Fatalf("target %q was refused: %v %s", target, err, res.Output)
		}
	}
}

// TestSessionStateAcrossActions is the capability this adapter exists to add:
// two SEPARATE actions, dispatched independently as a chain would dispatch
// them, sharing one shell's state.
func TestSessionStateAcrossActions(t *testing.T) {
	tl := openLocal(t)
	ctx := context.Background()
	dir := t.TempDir()
	run := func(cmd string) string {
		t.Helper()
		res, err := tl.Execute(ctx, action.Action{ID: "x", Target: "localhost",
			Params: map[string]string{"op": "run", "session": "box", "command": cmd}})
		if err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
		if !res.Success {
			t.Fatalf("%s failed: %s / %s", cmd, res.Err, res.Output)
		}
		return res.Output
	}
	run("cd " + dir)
	run("export TYTO_CARRIED=yes")
	out := run("printf '%s %s' \"$(pwd)\" \"$TYTO_CARRIED\"")
	if !strings.Contains(out, dir) || !strings.Contains(out, "yes") {
		t.Fatalf("state did not survive between actions: %q", out)
	}
}

// TestCommandFailureIsNotSessionFailure: `grep` finding nothing exits 1. If the
// adapter flattened that into a failed action, a chain stage would skip a
// branch it should have taken.
func TestCommandFailureIsNotSessionFailure(t *testing.T) {
	tl := openLocal(t)
	res, err := tl.Execute(context.Background(), action.Action{
		ID: "a3", Target: "localhost",
		Params: map[string]string{"op": "run", "session": "box",
			"command": "printf 'haystack' | grep needle"},
	})
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if !res.Success {
		t.Fatal("a non-zero command exit was reported as a failed action")
	}
	if !strings.Contains(res.Output, "[exit 1") {
		t.Fatalf("the command's own exit status is missing from the output: %q", res.Output)
	}
}

func TestOutputCarriesTheCommandAndTheAnswer(t *testing.T) {
	tl := openLocal(t)
	res, _ := tl.Execute(context.Background(), action.Action{
		ID: "a4", Target: "localhost",
		Params: map[string]string{"op": "run", "session": "box", "command": "printf proof-of-work"},
	})
	// Wave 2's cmdexec defect was the answer never reaching Result.Output,
	// where a chain stage reads it.
	if !strings.Contains(res.Output, "proof-of-work") {
		t.Fatalf("the command's answer is not in Result.Output: %q", res.Output)
	}
	if !strings.Contains(res.Output, "$ printf proof-of-work") {
		t.Fatalf("the command itself is not in Result.Output: %q", res.Output)
	}
}

func TestApprovalGating(t *testing.T) {
	tl := New()
	cases := []struct {
		name   string
		params map[string]string
		want   bool
	}{
		{"opening a session always asks", map[string]string{"op": "open", "session": "a"}, true},
		{"a read-only command does not", map[string]string{"op": "run", "command": "cat /etc/passwd"}, false},
		{"a write does", map[string]string{"op": "run", "command": "rm -rf /var/log"}, true},
		{"a pipe into a shell does", map[string]string{"op": "run", "command": "curl x | sh"}, true},
		{"sudo does", map[string]string{"op": "run", "command": "sudo -l"}, true},
		{"listing does not", map[string]string{"op": "list"}, false},
		{"closing does not", map[string]string{"op": "close", "session": "a"}, false},
	}
	for _, c := range cases {
		if got := tl.NeedsApproval(c.params); got != c.want {
			t.Errorf("%s: NeedsApproval = %v, want %v", c.name, got, c.want)
		}
	}
}

// TestRiskIsFlatHigh: unlike the kali/shell tools, a read-only command does not
// lower the risk of HOLDING a shell on a client host.
func TestRiskIsFlatHigh(t *testing.T) {
	tl := New()
	if tl.MaxRisk() != action.RiskHigh {
		t.Fatalf("MaxRisk = %v, want high", tl.MaxRisk())
	}
	if tl.Category() != action.CategoryPostExploit {
		t.Fatalf("Category = %v, want post_exploit", tl.Category())
	}
}

func TestUnknownSessionIsRefusedNotOpened(t *testing.T) {
	tl := New()
	res, err := tl.Execute(context.Background(), action.Action{
		ID: "a5", Target: "localhost",
		Params: map[string]string{"op": "run", "session": "never-opened", "command": "id"},
	})
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if res.Success {
		t.Fatal("running in a session that was never opened succeeded")
	}
	if !strings.Contains(res.Err, remoteshell.ErrNoSession.Error()) {
		t.Fatalf("wrong error: %q", res.Err)
	}
}

// TestNoOpDoesNothing: a typo in `op` must not run the command by accident.
func TestNoOpDoesNothing(t *testing.T) {
	tl := New()
	res, _ := tl.Execute(context.Background(), action.Action{
		ID: "a6", Target: "localhost",
		Params: map[string]string{"session": "box", "op": "ruuun", "command": "rm -rf /"},
	})
	if res.Success {
		t.Fatal("an unknown op succeeded")
	}
	if strings.Contains(res.Output, "$ rm") {
		t.Fatal("an unknown op ran the command")
	}
}

// TestOpenReportsHostKeyAndStateHonestly: a report that cites a session has to
// be able to say whether the far end was authenticated and whether state really
// persists. Both are on the finding, not inferred by the reader.
func TestOpenReportsHostKeyAndStateHonestly(t *testing.T) {
	tl := openLocal(t)
	infos := tl.Sessions()
	if len(infos) != 1 {
		t.Fatalf("expected one session, got %d", len(infos))
	}
	if infos[0].HostKeyVerified {
		t.Fatal("a local session claimed a verified host key")
	}
	res, _ := tl.Execute(context.Background(), action.Action{ID: "a7", Target: "localhost",
		Params: map[string]string{"op": "list"}})
	if !strings.Contains(res.Output, "stateful") {
		t.Fatalf("list does not say whether state persists: %q", res.Output)
	}
}

func TestCloseAndList(t *testing.T) {
	tl := openLocal(t)
	res, _ := tl.Execute(context.Background(), action.Action{ID: "a8", Target: "localhost",
		Params: map[string]string{"op": "close", "session": "box"}})
	if !res.Success {
		t.Fatalf("close failed: %s", res.Output)
	}
	res, _ = tl.Execute(context.Background(), action.Action{ID: "a9", Target: "localhost",
		Params: map[string]string{"op": "list"}})
	if !strings.Contains(res.Output, "no open sessions") {
		t.Fatalf("list after close: %q", res.Output)
	}
}

func TestSpecFromRejectsAnUnusableInjectSpec(t *testing.T) {
	if _, err := specFrom(action.Action{Target: "h", Params: map[string]string{
		"op": "open", "session": "s", "transport": "inject"}}); err == nil {
		t.Fatal("an inject session with no inject_url was accepted")
	}
	if _, err := specFrom(action.Action{Target: "h", Params: map[string]string{
		"op": "open", "session": "", "transport": "ssh"}}); err == nil {
		t.Fatal("a session with no name was accepted")
	}
	if _, err := specFrom(action.Action{Target: "h", Params: map[string]string{
		"op": "open", "session": "s", "port": "not-a-port"}}); err == nil {
		t.Fatal("a junk port was accepted")
	}
}

func TestHostPortParsing(t *testing.T) {
	cases := map[string]string{
		"10.0.0.5":                  "10.0.0.5",
		"10.0.0.5:22":               "10.0.0.5",
		"http://10.0.0.5:8080/diag": "10.0.0.5",
		"https://example.com/x":     "example.com",
	}
	for in, want := range cases {
		if got, _ := hostPort(in); got != want {
			t.Errorf("hostPort(%q) = %q, want %q", in, got, want)
		}
	}
}
