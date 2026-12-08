package remoteshell_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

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

func TestLocalSession_IsARealStatefulShell(t *testing.T) {
	requirePOSIX(t)
	m := remoteshell.NewManager()
	ctx := context.Background()
	s, err := m.Open(ctx, remoteshell.Spec{Name: "box", Transport: "local", Host: "localhost"})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer m.CloseAll()

	dir := t.TempDir()
	if _, err := s.Run(ctx, "cd "+dir); err != nil {
		t.Fatalf("cd: %v", err)
	}
	out, err := s.Run(ctx, "pwd")
	if err != nil {
		t.Fatalf("pwd: %v", err)
	}
	if strings.TrimSpace(out.Text) != dir {
		t.Fatalf("pwd = %q want %q", strings.TrimSpace(out.Text), dir)
	}
	if !s.Alive(ctx) {
		t.Fatal("session reported dead while answering commands")
	}
	// A local session is never presented as host-key verified: there is no far
	// end, and a report must not read it as a stronger claim than an ssh one.
	if s.Info().HostKeyVerified {
		t.Fatal("local session claimed a verified host key")
	}
}

func TestLocalSession_DeadAfterShellExits(t *testing.T) {
	requirePOSIX(t)
	m := remoteshell.NewManager()
	ctx := context.Background()
	s, err := m.Open(ctx, remoteshell.Spec{Name: "box", Transport: "local", Host: "localhost"})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer m.CloseAll()
	// Kill the shell from inside. The next command must report a dead session
	// rather than hang or return empty output that reads like a clean result.
	_, _ = s.Run(ctx, "exit 3")
	if _, err := s.Run(ctx, "printf still-here"); err == nil {
		t.Fatal("running in a shell that exited returned no error")
	}
	if s.Alive(ctx) {
		t.Fatal("a dead session reported itself alive")
	}
}

// vulnerableApp is a web app with a REAL command-injection hole: it shells out
// to /bin/sh with the parameter interpolated, exactly as the vulnerable code it
// stands in for does. Nothing here pretends to execute — the command runs.
func vulnerableApp(t *testing.T) *httptest.Server {
	t.Helper()
	requirePOSIX(t)
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.URL.Query().Get("host")
		cmd := exec.Command("/bin/sh", "-c", "ping -c 1 "+host)
		cmd.Dir = os.TempDir()
		out, _ := cmd.CombinedOutput()
		fmt.Fprintf(w, "<html><body><h1>diag</h1><pre>%s</pre></body></html>", out)
	}))
}

func TestInjectSession_RunsThroughARealInjectionHole(t *testing.T) {
	srv := vulnerableApp(t)
	defer srv.Close()
	u, _ := url.Parse(srv.URL)

	m := remoteshell.NewManager()
	ctx := context.Background()
	s, err := m.Open(ctx, remoteshell.Spec{
		Name: "web", Transport: "inject", Host: u.Hostname(),
		InjectURL: srv.URL + "/diag?host=127.0.0.1" + remoteshell.InjectMarker,
	})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer m.CloseAll()

	out, err := s.Run(ctx, "printf 'executed-on-the-far-side'")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if out.Text != "executed-on-the-far-side" {
		t.Fatalf("output = %q — the application's own page leaked into it, or nothing ran", out.Text)
	}
	if out.ExitCode != 0 {
		t.Fatalf("exit code = %d", out.ExitCode)
	}

	// The emulated working directory: a cd is remembered and re-applied, so a
	// relative path works in the next command even though every command is a
	// new shell.
	dir := t.TempDir()
	if _, err := s.Run(ctx, "cd "+dir); err != nil {
		t.Fatalf("cd: %v", err)
	}
	if _, err := s.Run(ctx, "printf 'loot' > evidence.txt"); err != nil {
		t.Fatalf("write: %v", err)
	}
	out, err = s.Run(ctx, "cat evidence.txt")
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if out.Text != "loot" {
		t.Fatalf("relative read = %q; the emulated cwd did not hold", out.Text)
	}
	if _, err := os.Stat(filepath.Join(dir, "evidence.txt")); err != nil {
		t.Fatalf("the file was not actually written: %v", err)
	}

	// And it must NOT claim to be a real shell: an exported variable cannot
	// survive, and Info has to say so up front.
	if s.Info().Stateful {
		t.Fatal("the inject transport claimed real shell state; it emulates the cwd and nothing else")
	}
	if _, err := s.Run(ctx, "export TYTO_X=1"); err != nil {
		t.Fatalf("export: %v", err)
	}
	out, _ = s.Run(ctx, "printf '[%s]' \"$TYTO_X\"")
	if out.Text != "[]" {
		t.Fatalf("an exported variable appeared to persist (%q) — then Info.Stateful is lying", out.Text)
	}
}

func TestInjectSession_RefusesAnUnusableSpec(t *testing.T) {
	m := remoteshell.NewManager()
	ctx := context.Background()
	if _, err := m.Open(ctx, remoteshell.Spec{Name: "a", Transport: "inject", Host: "h"}); err == nil {
		t.Fatal("an inject session with no URL opened")
	}
	if _, err := m.Open(ctx, remoteshell.Spec{Name: "b", Transport: "inject", Host: "h",
		InjectURL: "http://h/diag?host=1"}); err == nil {
		t.Fatal("an inject URL with no " + remoteshell.InjectMarker + " marker opened")
	}
	// A URL that answers but does not execute is NOT an open session.
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html>nothing ran here</html>")
	}))
	defer dead.Close()
	if _, err := m.Open(ctx, remoteshell.Spec{Name: "c", Transport: "inject", Host: "h",
		InjectURL: dead.URL + "/?host=x" + remoteshell.InjectMarker}); err == nil {
		t.Fatal("a non-executing endpoint produced an open session")
	}
	if len(m.List()) != 0 {
		t.Fatalf("failed opens registered %d sessions", len(m.List()))
	}
}

func TestUnknownTransportIsRefused(t *testing.T) {
	m := remoteshell.NewManager()
	if _, err := m.Open(context.Background(), remoteshell.Spec{Name: "x", Transport: "telepathy", Host: "h"}); err == nil {
		t.Fatal("an unknown transport opened a session")
	}
}

// reflectingApp is the shape most vulnerable diagnostics pages actually have:
// it ECHOES THE COMMAND BACK above the output, the way `$ ping -c 1 <host>` sits
// above the ping. The response therefore contains the session's markers twice —
// once in the reflected payload, once around the real output — and reading the
// FIRST pair hands the operator their own command back as though the target had
// produced it. That is the exact mistake that makes a scanner report its own
// payload as proof of execution, and the segmented lab caught this version of
// the transport doing it.
func reflectingApp(t *testing.T) *httptest.Server {
	t.Helper()
	requirePOSIX(t)
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.URL.Query().Get("host")
		line := "ping -c 1 " + host
		cmd := exec.Command("/bin/sh", "-c", line)
		cmd.Dir = os.TempDir()
		out, _ := cmd.CombinedOutput()
		// The reflection first, exactly as the real lab does it.
		fmt.Fprintf(w, "<html><body><pre>$ %s\n%s</pre></body></html>", line, out)
	}))
}

func TestInjectSessionIgnoresTheReflectedPayload(t *testing.T) {
	srv := reflectingApp(t)
	defer srv.Close()
	u, _ := url.Parse(srv.URL)

	m := remoteshell.NewManager()
	ctx := context.Background()
	s, err := m.Open(ctx, remoteshell.Spec{
		Name: "web", Transport: "inject", Host: u.Hostname(),
		InjectURL: srv.URL + "/diag?host=127.0.0.1" + remoteshell.InjectMarker,
	})
	if err != nil {
		t.Fatalf("open against a reflecting app: %v", err)
	}
	defer m.CloseAll()

	out, err := s.Run(ctx, "printf executed-not-reflected")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if out.Text != "executed-not-reflected" {
		t.Fatalf("output = %q — the reflected command leaked into it, so this transport "+
			"would report its own payload as the target's answer", out.Text)
	}
	if strings.Contains(out.Text, "printf") {
		t.Fatalf("the command itself came back as output: %q", out.Text)
	}
	if out.ExitCode != 0 {
		t.Errorf("exit code = %d, want 0", out.ExitCode)
	}
}
