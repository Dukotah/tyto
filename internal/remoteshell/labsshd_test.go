package remoteshell_test

import (
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/lab/sshd"
	"github.com/dukotah/tyto/internal/remoteshell"
)

// A REAL SSH SERVER, FOR REAL TESTS.
//
// These tests run against internal/lab/sshd — an actual SSH server with a real
// handshake, a real host key and real password auth, whose session channels run
// an actual /bin/sh on this machine. The transport, the framing and the state
// are therefore exercised by the same code path that will run against a
// client's host, and no test here asserts that a command "would have" worked.
//
// There was briefly a second, cut-down SSH server living in this package's own
// tests. It is gone: two implementations of the thing you measure with is how
// one of them quietly stops matching the other, which is the defect the lab
// package's comment is about.
func labServer(t *testing.T) (*sshd.Server, remoteshell.Spec) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh")
	}
	s, err := sshd.Start(sshd.Options{})
	if err != nil {
		t.Fatalf("start lab ssh host: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	kh, err := s.WriteKnownHosts(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	host, _, _ := strings.Cut(s.Addr, ":")
	return s, remoteshell.Spec{
		Name: "edge", Transport: "ssh", Host: host, Port: s.Port(),
		User: sshd.User, Password: sshd.Password, KnownHostsPath: kh,
	}
}
