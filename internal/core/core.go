package core

import (
	"fmt"
	"sync"
	"time"

	"github.com/dukotah/tyto/internal/audit"
	"github.com/dukotah/tyto/internal/state"
)

// Core is the append path. Everything that changes an engagement's world model
// goes through it, so the event log is authoritative by construction instead of
// by convention.
//
// It is safe for concurrent use: the append is serialized here and
// internal/audit serializes the chain itself, which is the groundwork for N
// agents appending to one engagement (REDESIGN.md phase 5). What this wave does
// NOT do is coordinate them — no claims, no leases, no agent identity beyond the
// Actor annotation.
type Core struct {
	mu         sync.Mutex
	log        *audit.Log
	actor      string
	engagement string
	// now is injectable so tests can pin timestamps. Production always uses the
	// wall clock; the projection side never reads a clock at all.
	now func() time.Time
}

// Options are the annotations stamped onto every event this Core appends.
type Options struct {
	// Actor names the writer ("engine", "mcp", or an agent identity).
	Actor string
	// Engagement is the engagement ID these events belong to.
	Engagement string
	// Now overrides the clock. Leave nil for time.Now().UTC().
	Now func() time.Time
}

// New wraps an already-open audit log as the engagement's event log.
//
// This is how the existing engine and MCP server adopt core without a second
// file appearing on disk: their audit log IS the event log. One append path, one
// fsync, one truth — the thing promoting the audit log to source of truth
// actually means.
func New(l *audit.Log, opts Options) *Core {
	if l == nil {
		return nil
	}
	now := opts.Now
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	return &Core{log: l, actor: opts.Actor, engagement: opts.Engagement, now: now}
}

// Open opens an engagement's log through a Store and returns a Core over it,
// plus the closer for the underlying handle.
func Open(s Store, engagementID string, opts Options) (*Core, func() error, error) {
	if s == nil {
		return nil, nil, fmt.Errorf("core: no store")
	}
	l, closer, err := s.Appender(engagementID)
	if err != nil {
		return nil, nil, err
	}
	if opts.Engagement == "" {
		opts.Engagement = engagementID
	}
	return New(l, opts), closer, nil
}

// Head returns the current chain head, or the genesis hash when there is no log.
func (c *Core) Head() string {
	if c == nil {
		return audit.GenesisHash
	}
	return c.log.Head()
}

// Append writes one event to the log. It stamps the schema version, the clock
// and the actor/engagement annotations when the caller left them unset.
//
// It returns the audit write error rather than swallowing it, for the same
// reason audit.Record does: a change the log did not record must not be allowed
// to become a change the world model believes in.
func (c *Core) Append(ev Event) error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.appendLocked(ev)
}

func (c *Core) appendLocked(ev Event) error {
	if ev.Kind == "" {
		return fmt.Errorf("core: event has no kind")
	}
	ev.V = SchemaVersion
	if ev.At.IsZero() {
		ev.At = c.now()
	}
	ev.At = ev.At.UTC()
	if ev.Actor == "" {
		ev.Actor = c.actor
	}
	if ev.Engagement == "" {
		ev.Engagement = c.engagement
	}
	data, err := ev.Data()
	if err != nil {
		return err
	}
	if err := c.log.Record(ev.Kind.AuditKind(), data); err != nil {
		return err
	}
	return nil
}

// OpenEngagement appends the stream's opening event. It is informational: it
// lets a bare log file say which engagement it belongs to, which a replay from a
// path (rather than through a Store) otherwise cannot know.
func (c *Core) OpenEngagement(id, client string) error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if id != "" {
		c.engagement = id
	}
	return c.appendLocked(Event{
		Kind:       KindEngagementOpened,
		Engagement: id,
		Decision:   &DecisionEvent{Verdict: "opened", Reason: client},
	})
}

// RecordDecision appends a guard verdict or operator decision.
func (c *Core) RecordDecision(d DecisionEvent) error {
	return c.Append(Event{Kind: KindDecision, Decision: &d})
}

// RecordResult appends the fact that an action ran.
func (c *Core) RecordResult(r ResultEvent) error {
	return c.Append(Event{Kind: KindActionResult, Result: &r})
}

// ObserveAsset, ObserveFinding, ObserveCredential and ObserveCoverage are the
// dual-write path: append the event, THEN fold it into the live world model, via
// exactly the same Apply the replay uses.
//
// Ordering is the invariant. The log is written first and a failed write aborts
// before the state is touched, so the in-memory model can never contain a fact
// the log cannot prove. It can briefly lack a fact the log already has (a crash
// between the two), and that is the harmless direction: the next replay supplies
// it.
//
// Routing the live mutation through Apply is what makes "the world model is a
// projection" true rather than aspirational. If these methods mutated state
// directly, the live model and the replayed model would be two code paths and
// would eventually disagree, which is the exact bug core exists to delete.
//
// A nil *Core applies to state only. That keeps the pre-core callers (and their
// tests) working unchanged while the new path is proven; it is the strangler
// seam, not a bypass, because the production wiring always supplies a Core and
// the invariants it protects live in internal/guard, upstream of here.
func (c *Core) ObserveAsset(st *state.State, a state.Asset) (bool, error) {
	if c == nil {
		return st.AddAsset(&a), nil
	}
	if a.FirstSeen.IsZero() {
		a.FirstSeen = c.now()
	}
	ev := Event{Kind: KindAssetObserved, At: a.FirstSeen, Asset: AssetEventOf(a)}
	return c.writeThrough(st, ev)
}

// ObserveFinding appends a finding and folds it in.
func (c *Core) ObserveFinding(st *state.State, f state.Finding) (bool, error) {
	if c == nil {
		return st.AddFinding(f), nil
	}
	if f.FoundAt.IsZero() {
		f.FoundAt = c.now()
	}
	if f.LastSeen.IsZero() {
		f.LastSeen = f.FoundAt
	}
	if f.Occurrences <= 0 {
		f.Occurrences = 1
	}
	// Compute the identity before logging, so the stored event carries the same
	// fingerprint the live state dedups on. Letting state derive it would mean the
	// log and the model disagreed about what this finding IS.
	if f.Fingerprint == "" {
		f.Fingerprint = f.ComputeFingerprint()
	}
	ev := Event{Kind: KindFindingObserved, At: f.FoundAt, Finding: FindingEventOf(f)}
	return c.writeThrough(st, ev)
}

// ObserveCredential appends a recovered credential (redacted — see
// CredentialEvent) and folds it in.
//
// The live state keeps the plaintext, because the operator's report needs it;
// only the log is redacted. That asymmetry is deliberate and is why this method
// does not simply Apply the event it wrote.
func (c *Core) ObserveCredential(st *state.State, cr state.Credential) (bool, error) {
	if c == nil {
		return st.AddCredential(cr), nil
	}
	if cr.FoundAt.IsZero() {
		cr.FoundAt = c.now()
	}
	ev := Event{Kind: KindCredentialRecovered, At: cr.FoundAt, Credential: CredentialEventOf(cr)}
	if err := c.Append(ev); err != nil {
		return false, err
	}
	return st.AddCredential(cr), nil
}

// ObserveCoverage appends a coverage anchor and folds it in.
func (c *Core) ObserveCoverage(st *state.State, an state.CoverageAnchor) (bool, error) {
	if c == nil {
		return st.AddCoverage(an), nil
	}
	if an.At.IsZero() {
		an.At = c.now()
	}
	ev := Event{Kind: KindCoverageAnchored, At: an.At, Coverage: CoverageEventOf(an)}
	return c.writeThrough(st, ev)
}

// writeThrough is the shared log-first-then-project body.
func (c *Core) writeThrough(st *state.State, ev Event) (bool, error) {
	if err := c.Append(ev); err != nil {
		return false, err
	}
	if ev.At.IsZero() {
		ev.At = c.now()
	}
	return Apply(st, ev)
}
