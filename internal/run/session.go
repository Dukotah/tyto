// Package run holds the Run session object (item B1): the one durable thing a
// tyto engagement run IS.
//
// Before this package, a run was implicit. The engine held its cycle counter,
// its dedup set and its token estimate in struct fields; the operator's budget
// lived in CLI flags; "why did it stop?" lived in one audit sentence; and the
// only thing that survived the process was a state snapshot with no notion of
// the run that produced it. You could not ask a stopped run what it had spent,
// what it was trying to achieve, or whether it was finished or merely
// interrupted — the answers were not written down anywhere.
//
// A Session writes them down: the engagement it belongs to, the goal tree it is
// working (B2), the budget envelope it is spending (B7), its clock, its usage
// ledger, its typed ending, and the state snapshot (assets, findings, graph,
// coverage, completed actions) that lets the frontier be recomputed exactly.
// One file, one run, resumable.
//
// What it deliberately is NOT: a place where anything is decided. A Session
// records; the guard authorizes and the engine acts. Nothing here can allow an
// action, and a resumed session carries no authority of its own — the engagement
// file and its grants are re-verified on every start.
package run

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/dukotah/tyto/internal/engagement"
	"github.com/dukotah/tyto/internal/state"
	"github.com/dukotah/tyto/internal/store"
)

// sessionVersion is the on-disk format version. A session written by a newer
// tyto than the one reading it is refused rather than half-understood.
const sessionVersion = 1

// Session is one run of one engagement, durable and resumable.
type Session struct {
	Version int    `json:"version"`
	ID      string `json:"id"`
	// EngagementID and ScopeHash bind the session to the engagement it was
	// started against. On resume they are checked: a snapshot taken under a
	// different scope is not this run's state, and silently continuing with it
	// would mean acting on findings gathered under an authorization that no
	// longer applies.
	EngagementID string `json:"engagement_id"`
	Client       string `json:"client,omitempty"`
	ScopeHash    string `json:"scope_hash,omitempty"`

	// Clock.
	StartedAt time.Time `json:"started_at"`
	EndedAt   time.Time `json:"ended_at,omitempty"`
	// Resumes counts how many times this session has been picked up again. It
	// makes "this run has been restarted nine times" visible in the report
	// instead of looking like one long clean run.
	Resumes int `json:"resumes,omitempty"`

	// Goals is the engagement's objectives as a tracked tree (B2). nil for a
	// session started before goals existed, which renders as "no objectives
	// stated" rather than as a failure.
	Goals *GoalTree `json:"goals,omitempty"`

	Budget   Budget   `json:"budget"`
	Usage    Ledger   `json:"usage"`
	Terminal Terminal `json:"terminal,omitempty"`

	// Snapshot is the state the run has accumulated: assets, findings, graph,
	// edges, coverage anchors and the canonical keys of completed actions. The
	// frontier is not stored because it is DERIVED from the assets and coverage
	// anchors — recomputing it is what guarantees a resumed frontier agrees with
	// the state it came from, rather than being a stale copy of it.
	Snapshot store.Snapshot `json:"snapshot"`
}

// NewSession opens a session for an engagement. The ID is random, so two runs of
// the same engagement are distinguishable in an audit trail.
func NewSession(eng *engagement.Engagement, b Budget) (*Session, error) {
	if eng == nil {
		return nil, fmt.Errorf("run: no engagement")
	}
	if err := b.Validate(); err != nil {
		return nil, err
	}
	return &Session{
		Version:      sessionVersion,
		ID:           newRunID(),
		EngagementID: eng.ID,
		Client:       eng.Client,
		ScopeHash:    eng.ScopeHash(),
		StartedAt:    time.Now().UTC(),
		Budget:       b,
		Goals:        Decompose(eng.Objectives),
	}, nil
}

// newRunID returns a short random run ID. crypto/rand cannot fail in practice;
// if it ever does, fall back to the clock rather than returning an empty ID,
// because an unidentifiable run is worse than a predictable one.
func newRunID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("run-%d", time.Now().UTC().UnixNano())
	}
	return "run-" + hex.EncodeToString(b[:])
}

// Capture folds the live state and the engine's completed-action keys into the
// session, stamps the clock, and records the ending. Call it on every exit path
// — including an interrupted one, which is the whole point.
func (s *Session) Capture(st *state.State, completedActions []string, t Terminal) {
	// Reconcile the goal tree against the state we are about to freeze, so a
	// session's goals and its findings can never tell different stories.
	if st != nil {
		s.Goals.Reconcile(st)
	}
	if st != nil {
		s.Snapshot = store.Capture(st, completedActions)
	} else {
		s.Snapshot.CompletedActions = completedActions
	}
	s.Terminal = t
	s.EndedAt = time.Now().UTC()
	s.Usage.EndedAt = s.EndedAt
	if s.Usage.StartedAt.IsZero() {
		s.Usage.StartedAt = s.StartedAt
	}
	s.Usage.Elapsed = s.Usage.EndedAt.Sub(s.Usage.StartedAt)
}

// Restore replays the session's snapshot into a fresh State and returns the
// completed-action keys to pre-seed the engine with, so a resumed run does not
// re-execute work it already did.
func (s *Session) Restore(st *state.State) []string {
	if st != nil {
		s.Snapshot.Into(st)
	}
	return s.Snapshot.CompletedActions
}

// Resume prepares a loaded session to be continued against eng. It fails closed
// on a mismatch: continuing a run whose state was gathered under a different
// engagement or a different scope would carry findings across an authorization
// boundary.
func (s *Session) Resume(eng *engagement.Engagement) error {
	if eng == nil {
		return fmt.Errorf("run: no engagement to resume against")
	}
	if s.Version > sessionVersion {
		return fmt.Errorf("run session %s was written by a newer tyto (format v%d, this build reads v%d)", s.ID, s.Version, sessionVersion)
	}
	if s.EngagementID != "" && s.EngagementID != eng.ID {
		return fmt.Errorf("run session belongs to engagement %q, not %q", s.EngagementID, eng.ID)
	}
	if h := eng.ScopeHash(); s.ScopeHash != "" && h != "" && s.ScopeHash != h {
		return fmt.Errorf("run session %s was recorded under a different scope (%s, now %s); start a new run rather than resuming across a scope change", s.ID, short(s.ScopeHash), short(h))
	}
	s.Resumes++
	s.EndedAt = time.Time{}
	s.Terminal = Terminal{}
	return nil
}

// short truncates a hash for an error message.
func short(h string) string {
	if len(h) <= 12 {
		return h
	}
	return h[:12]
}

// Findings and Assets report what the session is carrying, for callers that want
// the counts without replaying the snapshot.
func (s *Session) Findings() int { return len(s.Snapshot.Findings) }
func (s *Session) Assets() int   { return len(s.Snapshot.Assets) }

// Save writes the session as JSON, atomically: a crash mid-write must not leave
// a truncated session where a resumable one used to be. 0600 because the
// snapshot names client targets and quotes tool output.
func Save(path string, s *Session) error {
	if s == nil {
		return fmt.Errorf("run: nothing to save")
	}
	if s.Version == 0 {
		s.Version = sessionVersion
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tyto-run-*")
	if err != nil {
		return fmt.Errorf("run: save %s: %w", path, err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }() // no-op once the rename succeeded
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// Load reads a session from disk.
func Load(path string) (*Session, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var s Session
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("parse run session %s: %w", path, err)
	}
	if s.Version > sessionVersion {
		return nil, fmt.Errorf("run session %s: format v%d is newer than this build reads (v%d)", path, s.Version, sessionVersion)
	}
	return &s, nil
}

// DefaultPath is where a run session lives when the operator names no path:
// beside the audit log and the state snapshot, keyed by engagement.
func DefaultPath(engagementID string) string { return engagementID + ".run.json" }
