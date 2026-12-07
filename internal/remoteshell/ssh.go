package remoteshell

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// SSHTransport opens a real shell on a real host over SSH.
//
// HOST KEY POLICY, which is the part of this file that matters. The transport
// verifies the server's key against a known_hosts file and FAILS CLOSED when it
// cannot: an unknown host, a changed key, or an unreadable known_hosts file all
// stop the dial. ssh.InsecureIgnoreHostKey is reachable only through
// Spec.InsecureHostKey, which an operator has to set by name, which the adapter
// exposes as a typed parameter and the audit log records, and which makes
// Info.HostKeyVerified false for the life of the session so a report cannot
// quietly present an unauthenticated session as an authenticated one.
//
// This is not pedantry. During an engagement the operator is often on a network
// the client does not fully control, holding credentials the client gave them.
// A tool that trusts any key by default trains its operator to walk into a man
// in the middle with the client's own production credentials in hand.
type SSHTransport struct {
	// DialTimeout bounds the TCP connect and handshake. Zero means 15s.
	DialTimeout time.Duration
}

func (SSHTransport) Name() string { return "ssh" }

func (t SSHTransport) Dial(ctx context.Context, spec Spec) (Stream, Dialed, error) {
	if spec.Host == "" {
		return nil, Dialed{}, errors.New("ssh: no host")
	}
	port := spec.Port
	if port == 0 {
		port = 22
	}
	user := spec.User
	if user == "" {
		return nil, Dialed{}, errors.New("ssh: no user")
	}

	auths, err := sshAuths(spec)
	if err != nil {
		return nil, Dialed{}, err
	}
	hostKey, verified, err := hostKeyCallback(spec)
	if err != nil {
		return nil, Dialed{}, err
	}

	to := t.DialTimeout
	if to == 0 {
		to = 15 * time.Second
	}
	cfg := &ssh.ClientConfig{
		User:            user,
		Auth:            auths,
		HostKeyCallback: hostKey,
		Timeout:         to,
	}
	addr := net.JoinHostPort(spec.Host, strconv.Itoa(port))

	// Dial through a net.Dialer bound to the context so a hung connect obeys
	// the caller's deadline rather than only the config timeout.
	d := net.Dialer{Timeout: to}
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, Dialed{}, fmt.Errorf("ssh: dialing %s: %w", addr, err)
	}
	cc, chans, reqs, err := ssh.NewClientConn(raw, addr, cfg)
	if err != nil {
		_ = raw.Close()
		// The error can carry the server's key fingerprint on a mismatch,
		// which is exactly what the operator needs to see. Credentials cannot
		// appear here: ssh does not echo them back.
		return nil, Dialed{}, fmt.Errorf("ssh: handshake with %s: %w", addr, err)
	}
	client := ssh.NewClient(cc, chans, reqs)

	sess, err := client.NewSession()
	if err != nil {
		_ = client.Close()
		return nil, Dialed{}, fmt.Errorf("ssh: opening session: %w", err)
	}
	stdin, err := sess.StdinPipe()
	if err != nil {
		_ = sess.Close()
		_ = client.Close()
		return nil, Dialed{}, fmt.Errorf("ssh: stdin: %w", err)
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		_ = sess.Close()
		_ = client.Close()
		return nil, Dialed{}, fmt.Errorf("ssh: stdout: %w", err)
	}
	stderr, err := sess.StderrPipe()
	if err != nil {
		_ = sess.Close()
		_ = client.Close()
		return nil, Dialed{}, fmt.Errorf("ssh: stderr: %w", err)
	}
	// NO PTY is requested on purpose: a PTY echoes the commands we write back
	// at us and rewrites newlines, both of which the framing would then have to
	// guess its way around. `exec 2>&1` (run by newFramed) merges stderr for
	// everything the shell spawns afterwards; this pump covers the window
	// before that and anything the server writes to stderr itself.
	if err := sess.Shell(); err != nil {
		_ = sess.Close()
		_ = client.Close()
		return nil, Dialed{}, fmt.Errorf("ssh: starting shell: %w", err)
	}
	st := &sshStream{client: client, sess: sess, in: stdin, out: stdout}
	st.pumpStderr(stderr)
	return st, Dialed{HostKeyVerified: verified, Banner: string(cc.ServerVersion())}, nil
}

// sshAuths builds the auth methods from the spec, key first.
func sshAuths(spec Spec) ([]ssh.AuthMethod, error) {
	var auths []ssh.AuthMethod
	if spec.PrivateKeyPEM != "" {
		var signer ssh.Signer
		var err error
		if spec.KeyPassphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(spec.PrivateKeyPEM), []byte(spec.KeyPassphrase))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(spec.PrivateKeyPEM))
		}
		if err != nil {
			// Deliberately does not wrap err's message with the key material;
			// x/crypto's parse errors do not contain it.
			return nil, fmt.Errorf("ssh: unusable private key: %w", err)
		}
		auths = append(auths, ssh.PublicKeys(signer))
	}
	if spec.Password != "" {
		auths = append(auths, ssh.Password(spec.Password))
	}
	if len(auths) == 0 {
		return nil, errors.New("ssh: no credential given (need password or private_key)")
	}
	return auths, nil
}

// hostKeyCallback resolves the host key policy and reports whether the result
// actually verifies anything.
func hostKeyCallback(spec Spec) (ssh.HostKeyCallback, bool, error) {
	if spec.InsecureHostKey {
		//nolint:gosec // G106: reachable only when the operator set
		// insecure_host_key by name; Info reports the session as unverified and
		// the audit record carries the flag.
		return ssh.InsecureIgnoreHostKey(), false, nil
	}
	path := spec.KnownHostsPath
	if path == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, false, fmt.Errorf("ssh: no known_hosts path and no home directory: %w", err)
		}
		path = filepath.Join(home, ".ssh", "known_hosts")
	}
	if _, err := os.Stat(path); err != nil {
		return nil, false, fmt.Errorf("ssh: cannot verify the host key: %s is unreadable (%w). "+
			"Add the host to known_hosts, pass known_hosts=<path>, or set insecure_host_key=true "+
			"to accept an unverified key deliberately", path, err)
	}
	cb, err := knownhosts.New(path)
	if err != nil {
		return nil, false, fmt.Errorf("ssh: reading %s: %w", path, err)
	}
	return cb, true, nil
}

type sshStream struct {
	client *ssh.Client
	sess   *ssh.Session
	in     io.WriteCloser
	out    io.Reader
	// errBuf holds whatever the server wrote to stderr before `exec 2>&1`.
	errPipe io.Reader
}

func (s *sshStream) Read(p []byte) (int, error)  { return s.out.Read(p) }
func (s *sshStream) Write(p []byte) (int, error) { return s.in.Write(p) }

func (s *sshStream) Close() error {
	_ = s.in.Close()
	_ = s.sess.Close()
	return s.client.Close()
}

// pumpStderr drains the stderr channel so a server that writes there cannot
// block the session, and discards it: everything after `exec 2>&1` arrives on
// stdout, in order, which is what the operator needs to read.
func (s *sshStream) pumpStderr(r io.Reader) {
	s.errPipe = r
	go func() {
		_, _ = io.Copy(io.Discard, r)
	}()
}
