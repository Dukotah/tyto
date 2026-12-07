package remoteshell

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"golang.org/x/crypto/ssh"
)

// A REAL SSH SERVER, FOR REAL TESTS.
//
// This file stands up an actual SSH server — real protocol, real handshake,
// real host key, real auth — whose session channels run an actual /bin/sh on
// this machine. The tests against it therefore exercise the same code path that
// will run against a client's host: nothing about the transport, the framing or
// the state is simulated, and no test here is allowed to assert that a command
// "would have" worked.
//
// That distinction is the whole reason this package exists. The multi-host lab
// has a FakeShell whose root flag is a Python class attribute, and for four
// waves the chain-depth number partly measured that fake rather than tyto.
// A session layer proved only against a fake shell would repeat the mistake one
// level down.
type testSSHD struct {
	addr     string
	hostKey  ssh.Signer
	user     string
	password string
	ln       net.Listener
	// shell is the shell binary session channels run.
	shell string
}

func newTestSSHD(t *testing.T) *testSSHD {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh on this machine")
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("host key: %v", err)
	}
	der, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatalf("marshal host key: %v", err)
	}
	signer, err := ssh.ParsePrivateKey(pem.EncodeToMemory(der))
	if err != nil {
		t.Fatalf("parse host key: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	d := &testSSHD{
		addr: ln.Addr().String(), hostKey: signer, ln: ln,
		user: "svc-deploy", password: "lab-only-password", shell: "/bin/sh",
	}
	go d.serve(t)
	t.Cleanup(func() { _ = ln.Close() })
	return d
}

// knownHostsFile writes a known_hosts entry for this server, so the client's
// default (verify, fail closed) path is what the tests exercise.
func (d *testSSHD) knownHostsFile(t *testing.T) string {
	t.Helper()
	host, port, err := net.SplitHostPort(d.addr)
	if err != nil {
		t.Fatalf("addr: %v", err)
	}
	line := fmt.Sprintf("[%s]:%s %s\n", host, port,
		string(ssh.MarshalAuthorizedKey(d.hostKey.PublicKey())))
	p := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(p, []byte(line), 0o600); err != nil {
		t.Fatalf("known_hosts: %v", err)
	}
	return p
}

func (d *testSSHD) spec(t *testing.T, name string) Spec {
	t.Helper()
	host, port, _ := net.SplitHostPort(d.addr)
	p := 0
	_, _ = fmt.Sscanf(port, "%d", &p)
	return Spec{
		Name: name, Transport: "ssh", Host: host, Port: p,
		User: d.user, Password: d.password, KnownHostsPath: d.knownHostsFile(t),
	}
}

func (d *testSSHD) serve(t *testing.T) {
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == d.user && string(pass) == d.password {
				return nil, nil
			}
			return nil, fmt.Errorf("denied")
		},
	}
	cfg.AddHostKey(d.hostKey)
	for {
		nConn, err := d.ln.Accept()
		if err != nil {
			return
		}
		go d.handle(nConn, cfg)
	}
}

func (d *testSSHD) handle(nConn net.Conn, cfg *ssh.ServerConfig) {
	conn, chans, reqs, err := ssh.NewServerConn(nConn, cfg)
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()
	go ssh.DiscardRequests(reqs)
	for newCh := range chans {
		if newCh.ChannelType() != "session" {
			_ = newCh.Reject(ssh.UnknownChannelType, "only sessions")
			continue
		}
		ch, chReqs, err := newCh.Accept()
		if err != nil {
			continue
		}
		go d.session(ch, chReqs)
	}
}

// session runs a REAL shell for the channel. "shell" starts /bin/sh with the
// channel as its stdin/stdout/stderr; "exec" runs one command. Both are real
// processes doing real work on this machine's filesystem.
func (d *testSSHD) session(ch ssh.Channel, reqs <-chan *ssh.Request) {
	for req := range reqs {
		switch req.Type {
		case "shell", "exec":
			cmd := exec.Command(d.shell)
			if req.Type == "exec" {
				var payload struct{ Command string }
				_ = ssh.Unmarshal(req.Payload, &payload)
				cmd = exec.Command(d.shell, "-c", payload.Command)
			}
			cmd.Dir = os.TempDir()
			stdin, _ := cmd.StdinPipe()
			stdout, _ := cmd.StdoutPipe()
			stderr, _ := cmd.StderrPipe()
			if err := cmd.Start(); err != nil {
				_ = req.Reply(false, nil)
				_ = ch.Close()
				return
			}
			_ = req.Reply(true, nil)
			go func() { _, _ = io.Copy(stdin, ch); _ = stdin.Close() }()
			go func() { _, _ = io.Copy(ch, stdout) }()
			go func() { _, _ = io.Copy(ch.Stderr(), stderr) }()
			go func() {
				_ = cmd.Wait()
				_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
				_ = ch.Close()
			}()
		case "pty-req":
			// Refused on purpose: the client must not need one, and a test that
			// quietly got a PTY would hide a framing bug behind the PTY's own
			// line discipline.
			_ = req.Reply(false, nil)
		default:
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}
}
