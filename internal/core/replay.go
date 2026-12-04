package core

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/dukotah/tyto/internal/audit"
	"github.com/dukotah/tyto/internal/state"
)

// ReadEvents decodes the core events out of a hash-chained log stream, in append
// order. Non-core records (the engine's own decision/action/result/approval
// entries) are skipped, not an error: one chain carries both, which is the point
// of the namespaced kind.
//
// A malformed line is a hard error. A log that cannot be read completely cannot
// be replayed honestly, and a projection built from the half of a log that
// happened to parse is worse than a refusal.
func ReadEvents(rd io.Reader) ([]Event, error) {
	sc := bufio.NewScanner(rd)
	// Tool output lands in audit payloads, so a single record can be large.
	sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	var out []Event
	line := 0
	for sc.Scan() {
		line++
		raw := strings.TrimSpace(sc.Text())
		if raw == "" {
			continue
		}
		var e audit.Entry
		if err := json.Unmarshal([]byte(raw), &e); err != nil {
			return nil, fmt.Errorf("core: log line %d is not a readable record: %w", line, err)
		}
		if _, ok := KindOf(e.Kind); !ok {
			continue
		}
		ev, err := DecodeEvent(e.Kind, e.Data)
		if err != nil {
			return nil, fmt.Errorf("core: log line %d (seq %d): %w", line, e.Seq, err)
		}
		if ev.At.IsZero() {
			// Fall back to the record's own chained timestamp so the projection
			// still never has to reach for a clock.
			ev.At = e.Time.UTC()
		}
		out = append(out, ev)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("core: read log: %w", err)
	}
	return out, nil
}

// Replay rebuilds an engagement's world model from a log stream. This is the
// library form of `tyto replay`: given the log, you get the state, with no
// process, no engine and no network.
func Replay(rd io.Reader) (*state.State, []Event, error) {
	events, err := ReadEvents(rd)
	if err != nil {
		return nil, nil, err
	}
	st, err := Project(events)
	if err != nil {
		return nil, nil, err
	}
	return st, events, nil
}

// ReplayFile replays a log file at a path.
func ReplayFile(path string) (*state.State, []Event, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	return Replay(f)
}

// ReplayStore replays one engagement through a Store.
func ReplayStore(s Store, engagementID string) (*state.State, []Event, error) {
	if s == nil {
		return nil, nil, fmt.Errorf("core: no store")
	}
	rd, err := s.Reader(engagementID)
	if err != nil {
		return nil, nil, err
	}
	defer rd.Close()
	return Replay(rd)
}

// ErrBrokenChain is internal/audit's broken-chain sentinel, re-exported so a
// caller that only knows about core can still match on it.
var ErrBrokenChain = audit.ErrBrokenChain

// VerifyFile proves the log's hash chain is unbroken, or names the record that
// broke it. It is internal/audit's verifier unchanged: the event log and the
// audit log are one chain, so there is exactly one integrity check and core does
// not get to have a weaker one of its own.
func VerifyFile(path string) (audit.Result, error) { return audit.VerifyFile(path) }

// Verify proves the chain of a log stream.
func Verify(rd io.Reader) (audit.Result, error) { return audit.Verify(rd) }

// VerifyStore proves the chain of one engagement's log in a Store.
func VerifyStore(s Store, engagementID string) (audit.Result, error) {
	if s == nil {
		return audit.Result{}, fmt.Errorf("core: no store")
	}
	rd, err := s.Reader(engagementID)
	if err != nil {
		return audit.Result{}, err
	}
	defer rd.Close()
	return audit.Verify(rd)
}
