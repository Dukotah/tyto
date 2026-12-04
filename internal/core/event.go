// Package core makes the event log the single source of truth for an
// engagement, and the world model a projection of it.
//
// Before core there were two truths to keep in sync: internal/audit recorded
// what happened, and internal/state held a separate in-process world model that
// died with the process. Two `tyto mcp` processes were therefore two different
// worlds, which is why Claude subagents could not share an engagement.
//
// core closes that gap without replacing either package:
//
//   - every observation (asset, finding, credential, coverage anchor, decision)
//     is a TYPED, VERSIONED event appended to the existing hash-chained audit
//     log. The chaining, canonicalization and fail-closed fsync are
//     internal/audit's, unchanged — core does not reinvent or weaken them.
//   - the world model is rebuilt from that event stream by Project, into the
//     EXISTING internal/state graph. Same events in, same world model out.
//   - the live engine and MCP server write through core, so the log is
//     authoritative while the in-memory state they already use stays correct.
//
// Deliberately NOT here this wave: claims/leases, budgets, sessions, pivots.
// Those are later phases and depend on this one, not the other way round.
package core

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/dukotah/tyto/internal/state"
)

// SchemaVersion is the version stamped into every event's V field. It exists so
// a log written today is still readable after the schema grows: a reader that
// meets a version it does not know refuses the record rather than guessing at
// its meaning.
const SchemaVersion = 1

// KindPrefix namespaces core events inside the audit log's `kind` field.
//
// Core events and the legacy audit records (decision/action/result/approval/
// info) live in ONE file and ONE hash chain, which is the point: one append
// path, one fsync, one truth. The prefix is what lets a replay pick its own
// records out of that shared stream without having to understand, or be broken
// by, the free-form records the engine has always written.
const KindPrefix = "core."

// Kind names what an event asserts. The values are wire identifiers: they are
// written into logs that outlive this build, so they are append-only — rename
// one and every stored log becomes unreadable.
type Kind string

const (
	// KindEngagementOpened marks the start of an engagement's stream. It carries
	// the engagement ID and client so a log can identify itself.
	KindEngagementOpened Kind = "engagement_opened"
	// KindDecision records a guard verdict or an operator decision. It is
	// projection-inert: it is in the log for accountability and replay, and does
	// not mutate the world model.
	KindDecision Kind = "decision"
	// KindActionResult records that an action ran and how it ended. Also
	// projection-inert today; the observations it produced are their own events.
	KindActionResult Kind = "action_result"
	// KindAssetObserved, KindFindingObserved, KindCredentialRecovered and
	// KindCoverageAnchored are the four projecting events: between them they
	// rebuild the whole world model.
	KindAssetObserved       Kind = "asset_observed"
	KindFindingObserved     Kind = "finding_observed"
	KindCredentialRecovered Kind = "credential_recovered"
	KindCoverageAnchored    Kind = "coverage_anchored"
)

// AuditKind renders the kind as it appears in the audit log's `kind` field.
func (k Kind) AuditKind() string { return KindPrefix + string(k) }

// KindOf extracts a core Kind from an audit entry's kind field, reporting false
// for any record that is not a core event.
func KindOf(auditKind string) (Kind, bool) {
	if !strings.HasPrefix(auditKind, KindPrefix) {
		return "", false
	}
	return Kind(strings.TrimPrefix(auditKind, KindPrefix)), true
}

// Event is one typed, versioned assertion about an engagement.
//
// The payload structs below are deliberately NOT the internal/state types. The
// state types are free to change shape — they are in-process Go — whereas an
// event is a wire format on disk. Severity, for example, travels as the string
// "high" rather than state.Severity's integer, so renumbering that enum cannot
// silently re-label a stored finding.
type Event struct {
	V    int       `json:"v"`
	Kind Kind      `json:"kind"`
	At   time.Time `json:"at"`
	// Actor names who appended this event ("engine", "mcp", or later an agent
	// identity). It is an annotation, never a permission: nothing in core reads
	// it to decide whether an action may run.
	Actor string `json:"actor,omitempty"`
	// Engagement is the engagement this event belongs to.
	Engagement string `json:"engagement,omitempty"`

	Asset      *AssetEvent      `json:"asset,omitempty"`
	Finding    *FindingEvent    `json:"finding,omitempty"`
	Credential *CredentialEvent `json:"credential,omitempty"`
	Coverage   *CoverageEvent   `json:"coverage,omitempty"`
	Decision   *DecisionEvent   `json:"decision,omitempty"`
	Result     *ResultEvent     `json:"result,omitempty"`
}

// Prov is the wire form of state.Provenance: which action, with which tool,
// pointed at what, and when.
type Prov struct {
	Action  string    `json:"action,omitempty"`
	Tool    string    `json:"tool,omitempty"`
	Target  string    `json:"target,omitempty"`
	At      time.Time `json:"at,omitzero"`
	Derived bool      `json:"derived,omitempty"`
}

// AssetEvent is "this asset exists".
type AssetEvent struct {
	ID        string            `json:"id"`
	Type      string            `json:"type"`
	Value     string            `json:"value"`
	Attrs     map[string]string `json:"attrs,omitempty"`
	FoundBy   string            `json:"found_by,omitempty"`
	FirstSeen time.Time         `json:"first_seen"`
}

// FindingEvent is "this condition was observed on this target".
type FindingEvent struct {
	ID          string    `json:"id,omitempty"`
	Title       string    `json:"title"`
	Severity    string    `json:"severity"`
	Target      string    `json:"target"`
	Description string    `json:"description,omitempty"`
	Evidence    string    `json:"evidence,omitempty"`
	Tool        string    `json:"tool,omitempty"`
	Repro       string    `json:"repro,omitempty"`
	Impact      string    `json:"impact,omitempty"`
	CVSS        string    `json:"cvss,omitempty"`
	Param       string    `json:"param,omitempty"`
	Fingerprint string    `json:"fingerprint,omitempty"`
	Validated   bool      `json:"validated,omitempty"`
	FoundAt     time.Time `json:"found_at"`
	LastSeen    time.Time `json:"last_seen,omitzero"`
	Occurrences int       `json:"occurrences,omitempty"`
	Prov        Prov      `json:"prov,omitzero"`
}

// CredentialEvent is "a secret was recovered".
//
// It carries the credential's DESCRIPTORS and a SHA-256 handle of the secret,
// never the plaintext. The audit log has always redacted recovered secrets
// (state.Credential.Redacted) and promoting it to the event log does not get to
// quietly undo that: a log a client may be handed, or that may sit on disk after
// an engagement, must not be a secret store. The consequence is stated plainly
// rather than hidden: a replayed credential has its descriptors and its handle,
// and an empty Secret. Carrying plaintext loot across a replay is the loot
// store's job (REDESIGN.md phase 3), behind a decision the owner has to make.
//
// One consequence worth naming rather than discovering later: state's credential
// dedup key includes the secret, so on REPLAY two different secrets for the same
// (kind, username, target) collapse into one row. The live state is unaffected —
// it has the plaintext — so this only shows up in a replayed model, and it goes
// away when the loot store gives credentials their own identity.
type CredentialEvent struct {
	ID           string    `json:"id,omitempty"`
	Kind         string    `json:"kind"`
	Username     string    `json:"username,omitempty"`
	Target       string    `json:"target,omitempty"`
	Source       string    `json:"source,omitempty"`
	SecretSHA256 string    `json:"secret_sha256,omitempty"`
	SecretLast4  string    `json:"secret_last4,omitempty"`
	FoundAt      time.Time `json:"found_at"`
}

// CoverageEvent is "this toucher exercised this asset".
type CoverageEvent struct {
	AssetRef  string    `json:"asset_ref"`
	Kind      string    `json:"kind"`
	Ref       string    `json:"ref,omitempty"`
	Direction string    `json:"direction,omitempty"`
	Tool      string    `json:"tool,omitempty"`
	At        time.Time `json:"at"`
}

// DecisionEvent is a guard verdict or operator decision, for the record.
type DecisionEvent struct {
	ActionID string `json:"action_id,omitempty"`
	Tool     string `json:"tool,omitempty"`
	Target   string `json:"target,omitempty"`
	Verdict  string `json:"verdict"`
	Reason   string `json:"reason,omitempty"`
	// RiskClass is the annotation REDESIGN.md §2 asks for: the log can say "this
	// action was destructive-class" without risk being a gate negotiated
	// mid-engagement. It is written, never read back as policy.
	RiskClass string `json:"risk_class,omitempty"`
}

// ResultEvent records that an action ran.
type ResultEvent struct {
	ActionID string `json:"action_id"`
	Tool     string `json:"tool,omitempty"`
	Target   string `json:"target,omitempty"`
	Success  bool   `json:"success"`
	Error    string `json:"error,omitempty"`
	Findings int    `json:"findings,omitempty"`
	Assets   int    `json:"assets,omitempty"`
	Creds    int    `json:"creds,omitempty"`
}

// Data renders the event as the audit log's payload map. It round-trips through
// JSON on purpose: audit.Record canonicalizes its payload the same way before
// hashing, so what core hands it is already the shape a reader of the log sees.
func (e Event) Data() (map[string]any, error) {
	if e.V == 0 {
		e.V = SchemaVersion
	}
	b, err := json.Marshal(e)
	if err != nil {
		return nil, fmt.Errorf("core: encode %s event: %w", e.Kind, err)
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("core: canonicalize %s event: %w", e.Kind, err)
	}
	return out, nil
}

// DecodeEvent rebuilds an event from an audit entry's kind and payload. It fails
// closed on an unknown schema version: silently projecting a record whose
// meaning has changed would corrupt the world model in a way no test could see.
func DecodeEvent(auditKind string, data map[string]any) (Event, error) {
	kind, ok := KindOf(auditKind)
	if !ok {
		return Event{}, fmt.Errorf("core: %q is not a core event", auditKind)
	}
	b, err := json.Marshal(data)
	if err != nil {
		return Event{}, fmt.Errorf("core: re-encode %s payload: %w", kind, err)
	}
	var ev Event
	if err := json.Unmarshal(b, &ev); err != nil {
		return Event{}, fmt.Errorf("core: decode %s payload: %w", kind, err)
	}
	if ev.V > SchemaVersion {
		return Event{}, fmt.Errorf("core: %s event is schema v%d, this build understands up to v%d", kind, ev.V, SchemaVersion)
	}
	if ev.Kind == "" {
		ev.Kind = kind
	}
	if ev.Kind != kind {
		return Event{}, fmt.Errorf("core: event kind %q disagrees with record kind %q", ev.Kind, kind)
	}
	return ev, nil
}

// severityNames is the wire vocabulary for Finding severity, pinned here so the
// stored string cannot drift with state.Severity's integer values.
var severityNames = map[state.Severity]string{
	state.SeverityInfo:     "info",
	state.SeverityLow:      "low",
	state.SeverityMedium:   "medium",
	state.SeverityHigh:     "high",
	state.SeverityCritical: "critical",
}

var severityValues = func() map[string]state.Severity {
	m := make(map[string]state.Severity, len(severityNames))
	for k, v := range severityNames {
		m[v] = k
	}
	return m
}()

func severityName(s state.Severity) string {
	if n, ok := severityNames[s]; ok {
		return n
	}
	return "info"
}

func severityValue(n string) state.Severity {
	if s, ok := severityValues[strings.ToLower(strings.TrimSpace(n))]; ok {
		return s
	}
	return state.SeverityInfo
}
