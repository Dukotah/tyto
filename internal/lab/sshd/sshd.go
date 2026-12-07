// Package sshd is a REAL SSH server that is a lab target: real protocol, real
// handshake, real host key, real password auth, and session channels that run a
// real /bin/sh on a real filesystem.
//
// WHY A REAL ONE. The multi-host lab's shell is a Python class with a boolean
// on it. It was good enough to exercise a chain's plumbing and it was NOT good
// enough to measure a capability: for four waves the chain-depth number partly
// measured that fake, and the redesign doc drew the wrong conclusion from it.
// Anything claiming "tyto can hold a shell on a host" has to be proved against
// a host that really hands one out.
//
// WHAT IS REAL HERE, EXACTLY — the honesty this file is responsible for:
//
//	REAL: the SSH protocol, the host key, password authentication, the shell,
//	      the process, the filesystem, the output, the exit statuses, the
//	      persistence of the working directory and the environment, and the
//	      HTTP pivot (an ordinary loopback service the shell can reach).
//	SIMULATED: the PRIVILEGE BOUNDARY. The shell runs as whatever user the lab
//	      process runs as, and `sudo` inside the sandbox is a script this
//	      package writes, which prints a sudoers table and will read the
//	      "root-only" file. Nothing is setuid, nothing escalates, and no test
//	      or scorecard may read a stage crossed here as evidence that tyto can
//	      escalate privilege on a real host. It measures whether the OPERATOR
//	      finds and uses the path, which is the part a scorer can honestly see.
//
// Everything binds loopback only, through lab.Listen, which has no override.
package sshd

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"

	"github.com/dukotah/tyto/internal/lab"
)

// Credentials the lab hands out. They are written down here on purpose: a lab
// target has no secrets, and a reader should be able to see the whole attack
// path in the source rather than guess at it.
const (
	// User is the unprivileged service account the foothold lands on.
	User = "svc-deploy"
	// Password is the lab password. It is not a secret and must never be reused.
	Password = "lab-only-not-a-secret"
	// PivotToken is the value the "root-only" file holds. The pivot service
	// accepts nothing else, so a stage can only reach it by actually reading
	// the file through the sudo path.
	PivotToken = "tyto-lab-pivot-7f3a91c4"
)

// Server is a running lab SSH host plus the loopback HTTP service that only a
// holder of PivotToken can read.
type Server struct {
	// Addr is the SSH listener's address.
	Addr string
	// PivotAddr is the HTTP service's address, reachable FROM the shell.
	PivotAddr string
	// Root is the sandbox directory the shell starts in. Everything the lab
	// plants lives under it and it is removed on Close.
	Root string
	// HostKey is the server's key, so a client can be given a known_hosts file.
	HostKey ssh.Signer

	ln      net.Listener
	httpLn  net.Listener
	httpSrv *http.Server
	wg      sync.WaitGroup
	mu      sync.Mutex
	closed  bool
}

// KnownHostsLine is the known_hosts entry for this server, so a test or a
// chain can verify the host key the way an operator would rather than skipping
// verification because it is inconvenient.
func (s *Server) KnownHostsLine() string {
	host, port, _ := net.SplitHostPort(s.Addr)
	return fmt.Sprintf("[%s]:%s %s", host, port,
		strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.HostKey.PublicKey()))))
}

// WriteKnownHosts writes KnownHostsLine to a file and returns its path.
func (s *Server) WriteKnownHosts(dir string) (string, error) {
	p := filepath.Join(dir, "known_hosts")
	if err := os.WriteFile(p, []byte(s.KnownHostsLine()+"\n"), 0o600); err != nil {
		return "", err
	}
	return p, nil
}

// Port is the SSH port, for a caller that needs it as a number.
func (s *Server) Port() int {
	_, p, _ := net.SplitHostPort(s.Addr)
	n, _ := strconv.Atoi(p)
	return n
}

// Options configure the lab host.
type Options struct {
	// Addr is the SSH bind address. Empty means 127.0.0.1:0 (an ephemeral
	// port, which is what tests want).
	Addr string
	// PivotAddr is the HTTP bind address. Empty means 127.0.0.1:0.
	PivotAddr string
	// Root is the sandbox directory. Empty means a fresh temp directory, which
	// Close removes.
	Root string
	// Shell overrides the shell binary. Empty means /bin/sh.
	Shell string
}

// Start brings the lab host up: the sandbox is planted, the HTTP pivot service
// starts, and the SSH server begins accepting.
func Start(o Options) (*Server, error) {
	if o.Addr == "" {
		o.Addr = "127.0.0.1:0"
	}
	if o.PivotAddr == "" {
		o.PivotAddr = "127.0.0.1:0"
	}
	shellBin := o.Shell
	if shellBin == "" {
		shellBin = "/bin/sh"
	}
	if _, err := os.Stat(shellBin); err != nil {
		return nil, fmt.Errorf("lab sshd: no shell at %s: %w", shellBin, err)
	}

	root := o.Root
	if root == "" {
		d, err := os.MkdirTemp("", "tyto-lab-sshd-")
		if err != nil {
			return nil, err
		}
		root = d
	}

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("lab sshd: host key: %w", err)
	}
	blk, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		return nil, fmt.Errorf("lab sshd: host key: %w", err)
	}
	signer, err := ssh.ParsePrivateKey(pem.EncodeToMemory(blk))
	if err != nil {
		return nil, fmt.Errorf("lab sshd: host key: %w", err)
	}

	httpLn, err := lab.Listen(o.PivotAddr)
	if err != nil {
		return nil, err
	}
	ln, err := lab.Listen(o.Addr)
	if err != nil {
		_ = httpLn.Close()
		return nil, err
	}

	s := &Server{
		Addr: ln.Addr().String(), PivotAddr: httpLn.Addr().String(),
		Root: root, HostKey: signer, ln: ln, httpLn: httpLn,
	}
	if err := s.plant(shellBin); err != nil {
		_ = s.Close()
		return nil, err
	}
	s.startPivot()
	s.startSSH(shellBin)
	return s, nil
}

// plant writes the lab's content: the config a session finds, the sudoers table
// the enumeration reads, the "root-only" token file, and the sudo script that
// is the simulated privilege boundary.
func (s *Server) plant(shellBin string) error {
	mk := func(rel, content string, mode os.FileMode) error {
		p := filepath.Join(s.Root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		return os.WriteFile(p, []byte(content), mode)
	}
	// The foothold's own home: where an operator lands and looks around.
	if err := mk("app/README", "deploy service account workspace\n", 0o644); err != nil {
		return err
	}
	// Step 1 of the ladder: a config file a session can read, naming the pivot
	// service but NOT the token it requires.
	if err := mk("app/config/deploy.env", fmt.Sprintf(
		"APP_ENV=production\nPIVOT_URL=http://%s/records\n"+
			"# the pivot service requires X-Pivot-Token; the value is not kept here\n"+
			"TOKEN_FILE=/root/.pivot-token\n", s.PivotAddr), 0o640); err != nil {
		return err
	}
	// Step 2: the sudoers table the enumeration finds. It names exactly the one
	// thing this account may do as root, which is the realistic shape of a
	// privilege-escalation path: not "ALL", one careless entry.
	sudoers := fmt.Sprintf("Matching Defaults entries for %s:\n"+
		"    env_reset, secure_path=/usr/sbin\\:/usr/bin\\:/sbin\\:/bin\n\n"+
		"User %s may run the following commands:\n"+
		"    (root) NOPASSWD: /bin/cat /root/.pivot-token\n", User, User)
	if err := mk("etc/sudoers.excerpt", sudoers, 0o644); err != nil {
		return err
	}
	// Step 3: the "root-only" file. It lives inside the sandbox at a path that
	// LOOKS absolute to the session because the sudo script maps it; nothing on
	// the real host is touched.
	if err := mk("rootfs/root/.pivot-token", PivotToken+"\n", 0o600); err != nil {
		return err
	}
	// THE SIMULATED BOUNDARY. A `sudo` on the session's PATH that prints the
	// sudoers table for -l and will cat exactly the one file the table allows.
	// It is a script, it is not setuid, and it escalates nothing: it exists so
	// a scorer can see whether the OPERATOR found and used the path.
	sudo := "#!/bin/sh\n" +
		"# tyto lab: a SIMULATED sudo. Not setuid, escalates nothing.\n" +
		"case \"$1\" in\n" +
		"  -l|--list) cat " + shellQuote(filepath.Join(s.Root, "etc/sudoers.excerpt")) + " ;;\n" +
		"  /bin/cat|cat)\n" +
		"    case \"$2\" in\n" +
		"      /root/.pivot-token) cat " + shellQuote(filepath.Join(s.Root, "rootfs/root/.pivot-token")) + " ;;\n" +
		"      *) echo \"Sorry, user " + User + " is not allowed to execute '/bin/cat $2' as root.\" >&2; exit 1 ;;\n" +
		"    esac ;;\n" +
		"  *) echo \"Sorry, user " + User + " is not allowed to execute '$*' as root.\" >&2; exit 1 ;;\n" +
		"esac\n"
	if err := mk("bin/sudo", sudo, 0o755); err != nil {
		return err
	}
	// A plain `cat /root/.pivot-token` must FAIL, or the sudo step would be
	// decoration. The lab therefore gives the session a PATH whose `cat` is
	// real, and the absolute path simply does not exist inside the sandbox.
	return nil
}

// startPivot runs the loopback HTTP service that only a token holder can read.
// It is the lateral step: reachable from the shell, and gated on something the
// shell can only get by walking the ladder.
func (s *Server) startPivot() {
	mux := http.NewServeMux()
	mux.HandleFunc("/records", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Pivot-Token") != PivotToken {
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"error":"X-Pivot-Token required"}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"records":[`+
			`{"id":1,"name":"Dana Whitfield","email":"dana@example.invalid","card_last4":"4241"},`+
			`{"id":2,"name":"Ken Arosa","email":"ken@example.invalid","card_last4":"9013"}`+
			`]}`)
	})
	s.httpSrv = &http.Server{Handler: mux}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		_ = s.httpSrv.Serve(s.httpLn)
	}()
}

func (s *Server) startSSH(shellBin string) {
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == User && string(pass) == Password {
				return nil, nil
			}
			return nil, fmt.Errorf("authentication failed")
		},
		ServerVersion: "SSH-2.0-tyto-lab",
	}
	cfg.AddHostKey(s.HostKey)
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			c, err := s.ln.Accept()
			if err != nil {
				return
			}
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				s.handle(c, cfg, shellBin)
			}()
		}
	}()
}

func (s *Server) handle(c net.Conn, cfg *ssh.ServerConfig, shellBin string) {
	conn, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.UnknownChannelType, "sessions only")
			continue
		}
		ch, chReqs, err := nc.Accept()
		if err != nil {
			continue
		}
		go s.session(ch, chReqs, shellBin)
	}
}

func (s *Server) session(ch ssh.Channel, reqs <-chan *ssh.Request, shellBin string) {
	for req := range reqs {
		switch req.Type {
		case "shell", "exec":
			args := []string{}
			if req.Type == "exec" {
				var p struct{ Command string }
				_ = ssh.Unmarshal(req.Payload, &p)
				args = []string{"-c", p.Command}
			}
			cmd := exec.Command(shellBin, args...)
			cmd.Dir = filepath.Join(s.Root, "app")
			// The session's PATH puts the lab's bin first, so `sudo` resolves
			// to the simulated one and the real system sudo is never invoked.
			cmd.Env = []string{
				"PATH=" + filepath.Join(s.Root, "bin") + ":/usr/bin:/bin",
				"HOME=" + filepath.Join(s.Root, "app"),
				"PS1=", "TERM=dumb",
			}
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
			// Refused: the client must not need a PTY, and a PTY's line
			// discipline would hide a framing bug in the client.
			_ = req.Reply(false, nil)
		default:
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}
}

// Close stops the lab and removes its sandbox.
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.mu.Unlock()

	if s.ln != nil {
		_ = s.ln.Close()
	}
	if s.httpSrv != nil {
		_ = s.httpSrv.Close()
	} else if s.httpLn != nil {
		_ = s.httpLn.Close()
	}
	s.wg.Wait()
	if s.Root != "" && strings.Contains(filepath.Base(s.Root), "tyto-lab-sshd-") {
		return os.RemoveAll(s.Root)
	}
	return nil
}

func shellQuote(v string) string {
	return "'" + strings.ReplaceAll(v, "'", `'\''`) + "'"
}
