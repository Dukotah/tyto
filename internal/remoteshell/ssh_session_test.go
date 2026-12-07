package remoteshell_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/remoteshell"
)

// TestSSHSession_RealShellRealState is the test the chain-depth axis was
// missing: a real SSH connection to a real server whose session channel is a
// real /bin/sh, and shell STATE that actually persists between commands.
func TestSSHSession_RealShellRealState(t *testing.T) {
	_, base := labServer(t)
	m := remoteshell.NewManager()
	ctx := context.Background()

	s, err := m.Open(ctx, named(base, "edge"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = m.Close("edge") }()

	if info := s.Info(); !info.HostKeyVerified {
		t.Fatal("host key should be verified: the spec pointed at a known_hosts file holding this server's key")
	}
	if info := s.Info(); !info.Stateful {
		t.Fatal("an ssh session is a real shell and must report itself stateful")
	}

	// A real process, a real identity.
	out, err := s.Run(ctx, "id -u -n 2>/dev/null || whoami")
	if err != nil {
		t.Fatalf("whoami: %v", err)
	}
	if strings.TrimSpace(out.Text) == "" {
		t.Fatal("whoami returned nothing; the shell is not executing")
	}
	if out.ExitCode != 0 {
		t.Fatalf("exit code = %d, want 0 (output %q)", out.ExitCode, out.Text)
	}

	// STATE: a directory made in one command, entered in the next, and still
	// current in a third. This is the thing cmdexec cannot do.
	dir := filepath.Join(t.TempDir(), "stateful")
	if _, err := s.Run(ctx, "mkdir -p "+dir); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if _, err := s.Run(ctx, "cd "+dir); err != nil {
		t.Fatalf("cd: %v", err)
	}
	out, err = s.Run(ctx, "pwd")
	if err != nil {
		t.Fatalf("pwd: %v", err)
	}
	if got := strings.TrimSpace(out.Text); got != dir {
		t.Fatalf("pwd = %q, want %q — the cd did not persist, so this is not a session", got, dir)
	}

	// STATE: an exported variable survives, and the far end really expands it.
	if _, err := s.Run(ctx, "export TYTO_PROOF=carried-across-commands"); err != nil {
		t.Fatalf("export: %v", err)
	}
	out, err = s.Run(ctx, "printf '%s' \"$TYTO_PROOF\"")
	if err != nil {
		t.Fatalf("read var: %v", err)
	}
	if out.Text != "carried-across-commands" {
		t.Fatalf("exported variable = %q, want it carried", out.Text)
	}

	// A command that writes a file, and a later command that reads it: proof
	// the session acts on one filesystem over time.
	if _, err := s.Run(ctx, "printf 'db-password-from-config' > creds.txt"); err != nil {
		t.Fatalf("write: %v", err)
	}
	out, err = s.Run(ctx, "cat creds.txt")
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if out.Text != "db-password-from-config" {
		t.Fatalf("file contents = %q", out.Text)
	}
	if _, err := os.Stat(filepath.Join(dir, "creds.txt")); err != nil {
		t.Fatalf("the file the session wrote is not on disk: %v", err)
	}
}

// TestSSHSession_ExitStatusAndStderr proves the framing reads a real exit
// status and keeps stderr in the output, because an operator who cannot tell a
// failed command from a silent one will report the silence as a result.
func TestSSHSession_ExitStatusAndStderr(t *testing.T) {
	_, base := labServer(t)
	m := remoteshell.NewManager()
	ctx := context.Background()
	s, err := m.Open(ctx, named(base, "edge"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer m.CloseAll()

	out, err := s.Run(ctx, "exit_code_check() { return 7; }; exit_code_check")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if out.ExitCode != 7 {
		t.Fatalf("exit code = %d, want 7", out.ExitCode)
	}

	out, err = s.Run(ctx, "ls /definitely-not-here-93f2")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if out.ExitCode == 0 {
		t.Fatal("a failing ls reported success")
	}
	if !strings.Contains(strings.ToLower(out.Text), "no such file") {
		t.Fatalf("stderr was lost; output was %q", out.Text)
	}

	// A command printing nothing is distinguishable from a failure.
	out, err = s.Run(ctx, "true")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if out.Text != "" || out.ExitCode != 0 {
		t.Fatalf("silent success read as %q / %d", out.Text, out.ExitCode)
	}
}

// TestSSHSession_OutputBoundAndMarkerSafety covers the two ways framed output
// goes wrong: too much of it, and output that contains the framing itself.
func TestSSHSession_OutputBoundAndMarkerSafety(t *testing.T) {
	_, base := labServer(t)
	m := remoteshell.NewManager()
	ctx := context.Background()
	sp := named(base, "edge")
	sp.MaxOutput = 4 << 10
	s, err := m.Open(ctx, sp)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer m.CloseAll()

	out, err := s.Run(ctx, "i=0; while [ $i -lt 2000 ]; do printf 'AAAAAAAAAAAAAAAA\\n'; i=$((i+1)); done")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if !out.Truncated {
		t.Fatal("a 34 KB output was not marked truncated")
	}
	if len(out.Text) > sp.MaxOutput {
		t.Fatalf("output is %d bytes, over the %d bound", len(out.Text), sp.MaxOutput)
	}

	// The session must survive the truncation: the marker is still consumed, so
	// the NEXT command's output is its own and not the tail of the last one.
	out, err = s.Run(ctx, "printf 'next-command-is-clean'")
	if err != nil {
		t.Fatalf("run after truncation: %v", err)
	}
	if out.Text != "next-command-is-clean" {
		t.Fatalf("session lost sync after truncation: %q", out.Text)
	}

	// Output containing the marker PREFIX cannot end the read early, because
	// the per-session nonce is not in it.
	out, err = s.Run(ctx, "printf 'TYTO-END-not-the-real-nonce 0\\ntail-still-here'")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if !strings.Contains(out.Text, "tail-still-here") {
		t.Fatalf("a marker-lookalike in the output ended the read early: %q", out.Text)
	}
}

// TestSSHSession_HostKeyFailsClosed is the security test. An unknown host key
// must stop the dial, and accepting one must require saying so.
func TestSSHSession_HostKeyFailsClosed(t *testing.T) {
	_, base := labServer(t)
	m := remoteshell.NewManager()
	ctx := context.Background()

	// Empty known_hosts: the server's key is not in it.
	sp := named(base, "edge")
	sp.KnownHostsPath = filepath.Join(t.TempDir(), "empty_known_hosts")
	if err := os.WriteFile(sp.KnownHostsPath, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Open(ctx, sp); err == nil {
		m.CloseAll()
		t.Fatal("an unknown host key was accepted; the transport must fail closed")
	}

	// A missing known_hosts file is also a refusal, not a silent fallback.
	sp2 := named(base, "edge2")
	sp2.KnownHostsPath = filepath.Join(t.TempDir(), "does-not-exist")
	if _, err := m.Open(ctx, sp2); err == nil {
		m.CloseAll()
		t.Fatal("a missing known_hosts file was treated as permission to skip verification")
	}

	// Explicit opt-in works, and the session says it is unverified.
	sp3 := named(base, "edge3")
	sp3.KnownHostsPath = ""
	sp3.InsecureHostKey = true
	s, err := m.Open(ctx, sp3)
	if err != nil {
		t.Fatalf("insecure_host_key should connect: %v", err)
	}
	defer m.CloseAll()
	if s.Info().HostKeyVerified {
		t.Fatal("a session opened with insecure_host_key reported itself verified")
	}
}

// TestSSHSession_WrongPasswordIsNotASession guards against the failure mode
// where a refused login still registers a session that later stages then
// "use", producing empty results that read like a clean target.
func TestSSHSession_WrongPasswordIsNotASession(t *testing.T) {
	_, base := labServer(t)
	m := remoteshell.NewManager()
	sp := named(base, "edge")
	sp.Password = "not-the-password"
	if _, err := m.Open(context.Background(), sp); err == nil {
		m.CloseAll()
		t.Fatal("a refused login produced a session")
	}
	if len(m.List()) != 0 {
		t.Fatalf("a failed open left %d sessions registered", len(m.List()))
	}
}

// TestManager_Lifecycle covers the bookkeeping the adapter depends on.
func TestManager_Lifecycle(t *testing.T) {
	_, base := labServer(t)
	m := remoteshell.NewManager()
	ctx := context.Background()
	if _, err := m.Open(ctx, named(base, "edge")); err != nil {
		t.Fatalf("open: %v", err)
	}
	if _, err := m.Open(ctx, named(base, "edge")); err == nil {
		t.Fatal("re-opening a live session name must be refused, not silently replaced")
	}
	if _, err := m.Get("edge"); err != nil {
		t.Fatalf("get: %v", err)
	}
	if _, err := m.Get("nope"); err == nil {
		t.Fatal("Get of an unknown session succeeded")
	}
	if err := m.Close("edge"); err != nil {
		t.Fatalf("close: %v", err)
	}
	if _, err := m.Get("edge"); err == nil {
		t.Fatal("a closed session is still gettable")
	}
	// Re-open after close is fine: the name is free again.
	if _, err := m.Open(ctx, named(base, "edge")); err != nil {
		t.Fatalf("re-open after close: %v", err)
	}
	m.CloseAll()
	if len(m.List()) != 0 {
		t.Fatal("CloseAll left sessions behind")
	}
}

// TestSpecRedacted is the audit-log test: a spec must be loggable without
// logging the credential.
func TestSpecRedacted(t *testing.T) {
	sp := remoteshell.Spec{Name: "edge", Transport: "ssh", Host: "10.0.0.5", User: "svc",
		Password: "hunter2", PrivateKeyPEM: "-----BEGIN KEY-----", KeyPassphrase: "pp"}
	red := sp.Redacted()
	for k, v := range red {
		s, ok := v.(string)
		if !ok {
			continue
		}
		for _, secret := range []string{"hunter2", "BEGIN KEY", "pp"} {
			if strings.Contains(s, secret) {
				t.Fatalf("Redacted leaked %q in field %q", secret, k)
			}
		}
	}
	if red["password"] != "[redacted]" {
		t.Fatal("the fact that a password was used must survive redaction")
	}
}

// named returns the lab's spec under a different session name, so one test can
// hold several sessions against the same host.
func named(base remoteshell.Spec, name string) remoteshell.Spec {
	base.Name = name
	return base
}
