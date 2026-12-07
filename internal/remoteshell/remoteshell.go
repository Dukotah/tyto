// Package remoteshell is tyto's PERSISTENT SHELL SESSION layer: a real command
// session on a target host, held open across actions, with the state a shell
// actually has.
//
// WHY THIS EXISTS. Until now every command tyto could run on a target was a
// one-shot: `cmdexec` injects a command into an HTTP parameter, reads the output
// back out of the response, and that is the end of it. That is enough to PROVE
// remote code execution and it is honest about what it proved, but it is not how
// post-exploitation works. `cd /opt/app` has no effect on the next command.
// `export PGPASSWORD=...` is forgotten. A process you background is orphaned. A
// command that needs to read something the previous command wrote has nowhere to
// put it. Chains therefore had to carry every fact forward as a string through
// the chain's own state, and the engine's own measurement said as much: the
// chain-depth axis was capped by the absence of exactly this.
//
// WHAT A SESSION IS HERE. One long-lived shell on the far end, framed so each
// command's output and exit status can be read back unambiguously:
//
//	operator ──► Transport (ssh | local | inject) ──► /bin/sh on the target
//	                     one stream, many commands, one shell state
//
// Every command is written to that shell followed by a marker line carrying the
// command's exit status. Reading stops at the marker, so output is exactly what
// the command produced — no heuristics, no "wait 200ms and hope", and a command
// that prints nothing is distinguishable from one that failed.
//
// WHAT A SESSION IS NOT. It is not a way around the Scope Guard, and this
// package is deliberately incapable of becoming one:
//
//   - nothing here decides whether a command may run. A session is opened and
//     used by an adapter, and that adapter is dispatched through the same
//     guard → approval → audit path as every other tool. This package has no
//     access to the guard and no opinion about scope.
//   - a session is BOUND to the host it was opened against (Session.Host). The
//     adapter refuses to run a command whose action target is not that host, so
//     a session opened against an in-scope host cannot be aimed at a different
//     one after the guard has already ruled.
//   - secrets handed in to open a session (password, key passphrase) are held
//     in the Spec and never appear in Info, in Output, in an error, or in
//     anything this package formats. They are not readable back out of a
//     session once it is open.
//
// HOST KEY VERIFICATION IS ON. The ssh transport verifies the host key against
// a known-hosts file by default and fails closed when it cannot. Accepting an
// unknown key requires setting Spec.InsecureHostKey explicitly, which the
// adapter surfaces as a parameter the operator has to type and the audit log
// records. A pentest tool that silently trusts any key teaches its operator to
// accept a man in the middle during an engagement.
package remoteshell

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Errors this package returns. They are sentinels because callers (the adapter,
// the chain) have to tell "this session is gone" from "that command failed",
// and a string match is not a contract.
var (
	// ErrNoSession means the named session does not exist or has been closed.
	ErrNoSession = errors.New("no such shell session")
	// ErrClosed means the session was used after it was closed.
	ErrClosed = errors.New("shell session is closed")
	// ErrHostMismatch means a command was aimed at a host this session is not
	// bound to. It is the guard-integrity error: see the package comment.
	ErrHostMismatch = errors.New("command target is not this session's host")
	// ErrDead means the shell stopped answering — the connection dropped, the
	// far-end shell exited, or a command killed it.
	ErrDead = errors.New("shell session is dead")
)

// DefaultMaxOutput bounds a single command's captured output. Generous enough
// for a `ps aux`, a config file or a sudo -l table; small enough that one
// `cat /dev/urandom` cannot exhaust memory or fill an audit record. Output past
// the bound is dropped and the Output is marked Truncated — never silently cut.
const DefaultMaxOutput = 256 << 10

// DefaultTimeout bounds one command when the caller passes no deadline.
const DefaultTimeout = 30 * time.Second

// Output is what one command produced.
type Output struct {
	// Text is the command's combined stdout and stderr, with the framing
	// removed. Stderr is merged on purpose: an operator reading a shell wants
	// the error where it happened, in order, as a terminal would show it.
	Text string
	// ExitCode is the far-end shell's $? for the command. -1 means the exit
	// status could not be read (the marker never arrived, which also means the
	// session is now suspect).
	ExitCode int
	// Truncated reports that output was dropped at MaxOutput.
	Truncated bool
	// Duration is wall time for this command.
	Duration time.Duration
	// Cwd is the session's working directory AFTER the command, which is how a
	// caller sees that `cd` took effect. Empty when the session cannot report
	// it (the inject transport asks for it explicitly; a stream session tracks
	// it on request).
	Cwd string
}

// Info describes a session without exposing anything secret about it.
type Info struct {
	Name      string    `json:"name"`
	Transport string    `json:"transport"`
	Host      string    `json:"host"`
	Port      int       `json:"port,omitempty"`
	User      string    `json:"user,omitempty"`
	OpenedAt  time.Time `json:"opened_at"`
	LastUsed  time.Time `json:"last_used,omitempty"`
	Commands  int       `json:"commands"`
	Alive     bool      `json:"alive"`
	// HostKeyVerified reports whether the transport authenticated the far end.
	// False for a session opened with InsecureHostKey, and for transports where
	// the question does not apply (local, inject). A report that cites a
	// session should say which kind it was.
	HostKeyVerified bool `json:"host_key_verified"`
	// Stateful reports whether shell state (cwd, exported variables, shell
	// functions) actually persists between commands. True for a real shell over
	// ssh or a local process; FALSE for the inject transport, which has to
	// emulate the working directory and cannot carry anything else. A chain
	// that assumes persistence must check this rather than assume it.
	Stateful bool `json:"stateful"`
}

// Session is one persistent shell on one host.
type Session interface {
	// Run executes one command and returns what it printed.
	Run(ctx context.Context, cmd string) (Output, error)
	// Alive reports whether the far end still answers. It costs one command.
	Alive(ctx context.Context) bool
	// Info describes the session. It never contains a secret.
	Info() Info
	// Close releases the session. It is safe to call twice.
	Close() error
}

// Stream is the byte-level duplex a framed shell runs over: write commands,
// read output. The ssh and local transports both provide one.
type Stream interface {
	io.Reader
	io.Writer
	Close() error
}

// Transport opens a Stream to a shell on a target.
type Transport interface {
	// Name is the transport's identifier, as an operator types it.
	Name() string
	// Dial opens the shell. The returned Stream is a live shell's stdin/stdout
	// with stderr merged in.
	Dial(ctx context.Context, spec Spec) (Stream, Dialed, error)
}

// Dialed is what the transport learned while connecting — facts the session
// reports but cannot determine for itself.
type Dialed struct {
	// HostKeyVerified reports whether the far end's key was checked.
	HostKeyVerified bool
	// Banner is anything the far end said before the shell started, kept for
	// the audit record (an ssh server's version string, for instance).
	Banner string
}

// Spec is everything needed to open one session. It carries secrets, so it is
// never logged, never embedded in an error, and never returned by Info.
type Spec struct {
	// Name is the operator's handle for the session ("edge", "app-admin").
	Name string
	// Transport selects the transport: "ssh", "local" or "inject".
	Transport string
	// Host is the host this session is BOUND to. Every command run through the
	// session must name this host as its target.
	Host string
	Port int
	User string

	// --- ssh ---
	Password string
	// PrivateKeyPEM is a PEM-encoded private key. Preferred over Password.
	PrivateKeyPEM string
	// KeyPassphrase decrypts PrivateKeyPEM when it is encrypted.
	KeyPassphrase string
	// KnownHostsPath is the known_hosts file the host key is checked against.
	// Empty means ~/.ssh/known_hosts.
	KnownHostsPath string
	// InsecureHostKey accepts an unverified host key. It must be set
	// deliberately; nothing in this package sets it by default, and Info
	// reports the session as unverified for the life of the run.
	InsecureHostKey bool

	// --- inject ---
	// InjectURL is the injectable endpoint, with the injection point marked by
	// InjectMarker in a query parameter value (e.g.
	// "http://h/diag?host=127.0.0.1TYTOCMD").
	InjectURL string
	// InjectSeparator is the shell separator used to append the command to
	// whatever the parameter already feeds (";" by default).
	InjectSeparator string

	// MaxOutput overrides DefaultMaxOutput.
	MaxOutput int
	// Timeout overrides DefaultTimeout for a command with no deadline.
	Timeout time.Duration
}

// Redacted returns the spec with every secret removed, for logging. The names
// of the secrets that were present survive — an audit reader is entitled to
// know a password was used without being handed it.
func (s Spec) Redacted() map[string]any {
	m := map[string]any{"name": s.Name, "transport": s.Transport, "host": s.Host}
	if s.Port != 0 {
		m["port"] = s.Port
	}
	if s.User != "" {
		m["user"] = s.User
	}
	if s.Password != "" {
		m["password"] = "[redacted]"
	}
	if s.PrivateKeyPEM != "" {
		m["private_key"] = "[redacted]"
	}
	if s.KeyPassphrase != "" {
		m["key_passphrase"] = "[redacted]"
	}
	if s.InsecureHostKey {
		m["insecure_host_key"] = true
	}
	if s.InjectURL != "" {
		m["inject_url"] = s.InjectURL
	}
	return m
}

// marker framing.
//
// Each command is written as:
//
//	<command>
//	printf '\n%s %s\n' TYTO-END-<nonce> "$?"
//
// and output is read until the marker line. The nonce is per-session and
// unguessable-enough that a command echoing the literal marker text cannot end
// the read early by accident; a command that deliberately echoes it is a
// command the operator typed, and it still cannot escape the session.
const markerPrefix = "TYTO-END-"

func markerLine(nonce string) string { return markerPrefix + nonce }

// framed wraps a Stream as a Session. It is shared by every transport that
// gives us a real shell (ssh, local), which is why the framing lives here and
// not in a transport.
type framed struct {
	mu     sync.Mutex
	spec   Spec
	stream Stream
	br     *bufReader
	nonce  string

	info   Info
	closed bool
}

// newFramed starts a framed session on an open stream. It merges stderr into
// stdout for the life of the shell and verifies the shell answers before
// claiming the session is open — a transport that connects but whose shell
// never starts is a dead session, and it should be reported as a failure to
// open rather than as a session that fails on first use.
func newFramed(ctx context.Context, spec Spec, st Stream, d Dialed, nonce string) (*framed, error) {
	f := &framed{spec: spec, stream: st, br: newBufReader(st), nonce: nonce}
	f.info = Info{
		Name: spec.Name, Transport: spec.Transport, Host: spec.Host, Port: spec.Port,
		User: spec.User, OpenedAt: time.Now().UTC(), Alive: true,
		HostKeyVerified: d.HostKeyVerified, Stateful: true,
	}
	// Merge stderr for the whole session, and make the prompt irrelevant.
	if _, err := f.run(ctx, "exec 2>&1", false); err != nil {
		_ = st.Close()
		return nil, fmt.Errorf("shell did not answer: %w", err)
	}
	return f, nil
}

func (f *framed) Info() Info {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.info
}

func (f *framed) Run(ctx context.Context, cmd string) (Output, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return Output{}, ErrClosed
	}
	return f.run(ctx, cmd, true)
}

// run does the framing. counted=false is used for the session's own bookkeeping
// commands so they do not inflate the command count an audit record shows.
func (f *framed) run(ctx context.Context, cmd string, counted bool) (Output, error) {
	timeout := f.spec.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	start := time.Now()
	mark := markerLine(f.nonce)
	// The marker is printed by printf rather than echo: echo's handling of
	// backslashes varies between shells, printf's does not.
	payload := cmd + "\nprintf '\\n%s %s\\n' " + mark + " \"$?\"\n"
	if _, err := io.WriteString(f.stream, payload); err != nil {
		f.info.Alive = false
		return Output{}, fmt.Errorf("%w: writing command: %v", ErrDead, err)
	}
	max := f.spec.MaxOutput
	if max <= 0 {
		max = DefaultMaxOutput
	}
	text, code, truncated, err := f.br.readUntilMarker(ctx, mark, max)
	out := Output{Text: text, ExitCode: code, Truncated: truncated, Duration: time.Since(start)}
	if err != nil {
		f.info.Alive = false
		return out, fmt.Errorf("%w: %v", ErrDead, err)
	}
	if counted {
		f.info.Commands++
		f.info.LastUsed = time.Now().UTC()
	}
	return out, nil
}

func (f *framed) Alive(ctx context.Context) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return false
	}
	out, err := f.run(ctx, "printf alive", false)
	ok := err == nil && strings.Contains(out.Text, "alive")
	f.info.Alive = ok
	return ok
}

func (f *framed) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return nil
	}
	f.closed = true
	f.info.Alive = false
	// Ask the shell to leave politely; ignore the error, the stream is closing
	// either way.
	_, _ = io.WriteString(f.stream, "exit\n")
	return f.stream.Close()
}

// parseMarker pulls the exit status off a marker line.
func parseMarker(line, mark string) (int, bool) {
	if !strings.HasPrefix(line, mark) {
		return 0, false
	}
	rest := strings.TrimSpace(strings.TrimPrefix(line, mark))
	n, err := strconv.Atoi(rest)
	if err != nil {
		// The marker arrived without a parsable status. The command did finish,
		// so this is not a dead session, but the status is unknown.
		return -1, true
	}
	return n, true
}

// atoiSafe parses an exit status without importing strconv into every file.
func atoiSafe(s string) (int, error) { return strconv.Atoi(strings.TrimSpace(s)) }
