package remoteshell

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
)

// LocalTransport runs a real /bin/sh as a child process of tyto itself.
//
// It exists for three honest reasons, and not as a stand-in for a target:
//
//  1. the engine's own tests need a REAL shell with real state — a fake shell
//     that pretends `cd` worked is exactly the kind of instrument that let the
//     chain-depth axis be mis-measured for four waves;
//  2. an operator working on their own Kali box wants a session on it, and
//     routing that through the same framing, the same bounds and the same audit
//     path as a target session means there is one code path to trust;
//  3. a session against the loopback proving ground is a real session by any
//     definition, and the lab should not need a special case.
//
// Its Host is always the reserved value "localhost" and the adapter treats it
// as the operator's own box, not as a client asset.
type LocalTransport struct {
	// Shell overrides the shell binary. Empty means /bin/sh.
	Shell string
}

func (LocalTransport) Name() string { return "local" }

type localStream struct {
	cmd  *exec.Cmd
	in   io.WriteCloser
	out  io.ReadCloser
	done chan struct{}
}

func (s *localStream) Read(p []byte) (int, error)  { return s.out.Read(p) }
func (s *localStream) Write(p []byte) (int, error) { return s.in.Write(p) }

// Close hangs the shell up. Closing stdin is what a shell reads as end of
// input, so a healthy shell exits on its own; the kill is the backstop for one
// that does not, because a leaked /bin/sh per session is a file-descriptor leak
// in a long run.
//
// It returns nil for the already-exited case ON PURPOSE. Wait closes the pipes
// it created, so closing them afterwards reports "file already closed" — the
// shell is gone, which is exactly what Close was asked to do, and surfacing an
// error there made a successful `op=close` read as a failure.
func (s *localStream) Close() error {
	_ = s.in.Close()
	go func() {
		_ = s.cmd.Wait()
		close(s.done)
	}()
	select {
	case <-s.done:
	case <-timeAfter():
		if s.cmd.Process != nil {
			_ = s.cmd.Process.Kill()
		}
		<-s.done
	}
	if err := s.out.Close(); err != nil && !errors.Is(err, os.ErrClosed) {
		return err
	}
	return nil
}

func (t LocalTransport) Dial(ctx context.Context, spec Spec) (Stream, Dialed, error) {
	sh := t.Shell
	if sh == "" {
		sh = "/bin/sh"
	}
	cmd := exec.Command(sh)
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, Dialed{}, fmt.Errorf("local shell stdin: %w", err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, Dialed{}, fmt.Errorf("local shell stdout: %w", err)
	}
	// Stderr goes to the same pipe so the framing sees one ordered stream; the
	// session also runs `exec 2>&1` on open, which covers anything the shell
	// spawns afterwards.
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		return nil, Dialed{}, fmt.Errorf("starting %s: %w", sh, err)
	}
	st := &localStream{cmd: cmd, in: in, out: out, done: make(chan struct{})}
	// HostKeyVerified is false and stays false: there is no far end to
	// authenticate, and claiming otherwise would make a local session look
	// stronger in a report than a verified ssh one.
	return st, Dialed{HostKeyVerified: false, Banner: sh}, nil
}
