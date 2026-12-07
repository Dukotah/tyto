package remoteshell

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
)

// bufReader reads a shell's output stream without ever blocking a caller past
// its context.
//
// A shell's stdout cannot be read with a deadline: io.Reader has no Read
// timeout, and a command that hangs would hang the operator with it. So one
// goroutine owns the stream and pushes what it reads onto a channel, and
// readUntilMarker selects on that channel against the caller's context. A
// command that never prints its marker therefore times out, the session is
// marked dead, and the goroutine is left to exit when the stream closes — which
// Close does.
type bufReader struct {
	mu   sync.Mutex
	buf  strings.Builder
	ch   chan []byte
	errc chan error
	once sync.Once
	r    io.Reader
}

func newBufReader(r io.Reader) *bufReader {
	b := &bufReader{ch: make(chan []byte, 16), errc: make(chan error, 1), r: r}
	return b
}

func (b *bufReader) start() {
	b.once.Do(func() {
		go func() {
			p := make([]byte, 8<<10)
			for {
				n, err := b.r.Read(p)
				if n > 0 {
					chunk := make([]byte, n)
					copy(chunk, p[:n])
					b.ch <- chunk
				}
				if err != nil {
					b.errc <- err
					close(b.ch)
					return
				}
			}
		}()
	})
}

// readUntilMarker accumulates output until a line beginning with mark arrives,
// and returns everything before it plus the exit status the marker carried.
//
// Bounding is applied to what is RETURNED, not to what is read: the marker must
// still be found or the session is out of sync for every later command, so a
// `cat` of something enormous is drained and the excess dropped. Truncated says
// so.
func (b *bufReader) readUntilMarker(ctx context.Context, mark string, max int) (text string, code int, truncated bool, err error) {
	b.start()
	b.mu.Lock()
	defer b.mu.Unlock()

	for {
		// Is the marker already in what we hold?
		if t, c, tr, found := b.takeThroughMarker(mark, max); found {
			return t, c, tr, nil
		}
		select {
		case <-ctx.Done():
			// Leave the buffer as it is: the marker may still arrive, and the
			// next command would then read it as its own. The session is dead
			// to the caller, which is the honest verdict — a half-read shell
			// cannot be trusted to frame the next command.
			return b.drainBounded(max), -1, true, fmt.Errorf("timed out waiting for the command to finish: %w", ctx.Err())
		case chunk, ok := <-b.ch:
			if !ok {
				var rerr error
				select {
				case rerr = <-b.errc:
				default:
					rerr = io.EOF
				}
				if t, c, tr, found := b.takeThroughMarker(mark, max); found {
					return t, c, tr, nil
				}
				if errors.Is(rerr, io.EOF) {
					return b.drainBounded(max), -1, false, errors.New("the shell closed before the command finished")
				}
				return b.drainBounded(max), -1, false, rerr
			}
			b.buf.Write(chunk)
		}
	}
}

// takeThroughMarker looks for a marker line in the buffer. On success it
// consumes everything up to and including that line and leaves the rest (a
// shell can write the next prompt or trailing newline before we read again).
func (b *bufReader) takeThroughMarker(mark string, max int) (string, int, bool, bool) {
	s := b.buf.String()
	idx := strings.Index(s, mark)
	if idx < 0 {
		return "", 0, false, false
	}
	// The marker line ends at the next newline; without one, wait for it, since
	// the exit status is after the marker text.
	nl := strings.Index(s[idx:], "\n")
	if nl < 0 {
		return "", 0, false, false
	}
	line := s[idx : idx+nl]
	code, ok := parseMarker(line, mark)
	if !ok {
		return "", 0, false, false
	}
	before := s[:idx]
	rest := s[idx+nl+1:]
	b.buf.Reset()
	b.buf.WriteString(rest)

	out := strings.TrimSuffix(before, "\n")
	// Strip the carriage returns a PTY-backed shell adds. Transports here ask
	// for no PTY, but an ssh server can still be configured to give one.
	out = strings.ReplaceAll(out, "\r\n", "\n")
	truncated := false
	if len(out) > max {
		out = out[:max]
		truncated = true
	}
	return out, code, truncated, true
}

// drainBounded returns what is held, bounded, without consuming the buffer's
// tail — used on the error paths where the marker never came.
func (b *bufReader) drainBounded(max int) string {
	s := b.buf.String()
	if len(s) > max {
		return s[:max]
	}
	return s
}
