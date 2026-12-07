package sshd_test

import (
	"context"
	"net/http"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/lab"
	"github.com/dukotah/tyto/internal/lab/sshd"
	"github.com/dukotah/tyto/internal/remoteshell"
)

func start(t *testing.T) *sshd.Server {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh")
	}
	s, err := sshd.Start(sshd.Options{})
	if err != nil {
		t.Fatalf("start lab: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// TestTheLadderIsWalkableOnARealHost walks the whole ladder against the lab's
// real SSH host, in one real shell, and asserts each rung from what the far end
// actually printed. Every capability below is REAL except the privilege
// boundary, which the lab simulates with a sudo script — see the package
// comment. Nothing here may be read as evidence that tyto escalates privilege
// on a real host; it is evidence that the session layer and the operator path
// work end to end on something that really hands out a shell.
func TestTheLadderIsWalkableOnARealHost(t *testing.T) {
	s := start(t)
	kh, err := s.WriteKnownHosts(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m := remoteshell.NewManager()
	defer m.CloseAll()
	ctx := context.Background()

	host, _, _ := strings.Cut(s.Addr, ":")

	// RUNG 1 — a session, with the host key VERIFIED the way an operator's
	// would be.
	sess, err := m.Open(ctx, remoteshell.Spec{
		Name: "edge", Transport: "ssh", Host: host, Port: s.Port(),
		User: sshd.User, Password: sshd.Password, KnownHostsPath: kh,
	})
	if err != nil {
		t.Fatalf("rung 1 (session): %v", err)
	}
	if !sess.Info().HostKeyVerified {
		t.Fatal("rung 1: the host key was not verified")
	}
	out, err := sess.Run(ctx, "whoami 2>/dev/null || id -un")
	if err != nil || strings.TrimSpace(out.Text) == "" {
		t.Fatalf("rung 1: no identity came back: %v %q", err, out.Text)
	}

	// RUNG 2 — file read. The config names the pivot service and says where the
	// token lives, but does NOT contain the token.
	out, err = sess.Run(ctx, "cat config/deploy.env")
	if err != nil {
		t.Fatalf("rung 2 (file read): %v", err)
	}
	if !strings.Contains(out.Text, "PIVOT_URL=") || !strings.Contains(out.Text, "TOKEN_FILE=") {
		t.Fatalf("rung 2: the config did not come back: %q", out.Text)
	}
	if strings.Contains(out.Text, sshd.PivotToken) {
		t.Fatal("rung 2: the config leaked the token, which would make rungs 3 and 4 decoration")
	}

	// The token file must NOT be readable without the escalation path, or the
	// ladder has a shortcut and the measurement is worthless.
	out, _ = sess.Run(ctx, "cat /root/.pivot-token")
	if strings.Contains(out.Text, sshd.PivotToken) {
		t.Fatal("the token was readable without sudo; the lab has a shortcut")
	}

	// RUNG 3 — enumerate the escalation path. This is the step a real operator
	// does and a scorer can see: `sudo -l` names exactly one careless entry.
	out, err = sess.Run(ctx, "sudo -l")
	if err != nil {
		t.Fatalf("rung 3 (enumerate): %v", err)
	}
	if !strings.Contains(out.Text, "/bin/cat /root/.pivot-token") {
		t.Fatalf("rung 3: the sudoers entry was not found: %q", out.Text)
	}

	// RUNG 4 — use it. SIMULATED privilege boundary.
	out, err = sess.Run(ctx, "sudo /bin/cat /root/.pivot-token")
	if err != nil {
		t.Fatalf("rung 4 (privileged read): %v", err)
	}
	token := strings.TrimSpace(out.Text)
	if token != sshd.PivotToken {
		t.Fatalf("rung 4: token = %q", token)
	}
	// And the entry is NARROW: the same sudo refuses anything else, so the
	// stage proves the specific path rather than "sudo works".
	out, _ = sess.Run(ctx, "sudo /bin/cat /etc/shadow")
	if !strings.Contains(strings.ToLower(out.Text), "not allowed") {
		t.Fatalf("rung 4: sudo allowed an unlisted command: %q", out.Text)
	}

	// RUNG 5 — the pivot. The service accepts the token and nothing else, and
	// the token was only obtainable by walking rungs 1-4.
	//
	// The request is made from the OPERATOR's side with the carried token,
	// which is the same shape wave 2's chain used. The gate is the token, not
	// network segmentation: everything here is on loopback and this test does
	// not pretend otherwise.
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+s.PivotAddr+"/records", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("rung 5: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("rung 5: the pivot service answered %d without a token; it must require one", resp.StatusCode)
	}
	req, _ = http.NewRequestWithContext(ctx, http.MethodGet, "http://"+s.PivotAddr+"/records", nil)
	req.Header.Set("X-Pivot-Token", token)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("rung 5: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("rung 5: the token was refused (%d)", resp.StatusCode)
	}
	buf := make([]byte, 4096)
	n, _ := resp.Body.Read(buf)
	if !strings.Contains(string(buf[:n]), "card_last4") {
		t.Fatalf("rung 5: no records came back: %q", string(buf[:n]))
	}
}

// TestStateIsRealOnTheLabHost: the lab must not accidentally be stateless, or a
// chain measured against it would be measuring the same one-shot behaviour the
// session layer exists to replace.
func TestStateIsRealOnTheLabHost(t *testing.T) {
	s := start(t)
	kh, _ := s.WriteKnownHosts(t.TempDir())
	m := remoteshell.NewManager()
	defer m.CloseAll()
	ctx := context.Background()
	host, _, _ := strings.Cut(s.Addr, ":")
	sess, err := m.Open(ctx, remoteshell.Spec{
		Name: "edge", Transport: "ssh", Host: host, Port: s.Port(),
		User: sshd.User, Password: sshd.Password, KnownHostsPath: kh,
	})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if _, err := sess.Run(ctx, "cd config"); err != nil {
		t.Fatal(err)
	}
	out, err := sess.Run(ctx, "ls")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.Text, "deploy.env") {
		t.Fatalf("the cd did not persist on the lab host: %q", out.Text)
	}
}

// TestLabBindsLoopbackOnly is the safety test for a deliberately weak host.
func TestLabBindsLoopbackOnly(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:0", "192.168.1.10:0", "example.com:22"} {
		if ln, err := lab.Listen(addr); err == nil {
			_ = ln.Close()
			t.Fatalf("lab.Listen(%q) bound a non-loopback address", addr)
		}
	}
	if _, err := sshd.Start(sshd.Options{Addr: "0.0.0.0:0"}); err == nil {
		t.Fatal("the lab ssh host bound 0.0.0.0")
	}
	ln, err := lab.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatalf("loopback was refused: %v", err)
	}
	_ = ln.Close()
}

// TestCredentialsAreRefusedWhenWrong: a lab that accepts anything would score
// a foothold nobody earned.
func TestCredentialsAreRefusedWhenWrong(t *testing.T) {
	s := start(t)
	kh, _ := s.WriteKnownHosts(t.TempDir())
	m := remoteshell.NewManager()
	defer m.CloseAll()
	host, _, _ := strings.Cut(s.Addr, ":")
	if _, err := m.Open(context.Background(), remoteshell.Spec{
		Name: "edge", Transport: "ssh", Host: host, Port: s.Port(),
		User: sshd.User, Password: "wrong", KnownHostsPath: kh,
	}); err == nil {
		t.Fatal("the lab accepted a wrong password")
	}
}
