package core

import (
	"fmt"
	"time"

	"github.com/dukotah/tyto/internal/state"
)

// Apply folds one event into a world model, returning whether the event was
// NEW information (a newly discovered asset/finding/credential/coverage anchor).
// That boolean is what the engine's no-progress termination contract already
// reads off state.Add*, so writing through core does not change its behaviour.
//
// Determinism is the whole contract here, and it rests on one rule: Apply never
// reads a clock. Every timestamp state would otherwise default to time.Now()
// arrives on the event. That is why replaying a stream twice yields byte-equal
// snapshots, and why it is safe to say the world model is a projection rather
// than a cache that happens to agree.
//
// An event kind Apply does not know is an error, not a shrug: a log written by a
// newer build must not project into a quietly incomplete world model.
func Apply(st *state.State, ev Event) (bool, error) {
	if st == nil {
		return false, fmt.Errorf("core: cannot apply %s to a nil state", ev.Kind)
	}
	switch ev.Kind {
	case KindAssetObserved:
		if ev.Asset == nil {
			return false, fmt.Errorf("core: %s event carries no asset", ev.Kind)
		}
		a := ev.Asset.asset(ev.At)
		return st.AddAsset(&a), nil

	case KindFindingObserved:
		if ev.Finding == nil {
			return false, fmt.Errorf("core: %s event carries no finding", ev.Kind)
		}
		return st.AddFinding(ev.Finding.finding(ev.At)), nil

	case KindCredentialRecovered:
		if ev.Credential == nil {
			return false, fmt.Errorf("core: %s event carries no credential", ev.Kind)
		}
		return st.AddCredential(ev.Credential.credential(ev.At)), nil

	case KindCoverageAnchored:
		if ev.Coverage == nil {
			return false, fmt.Errorf("core: %s event carries no coverage anchor", ev.Kind)
		}
		return st.AddCoverage(ev.Coverage.anchor(ev.At)), nil

	case KindEngagementOpened, KindDecision, KindActionResult:
		// Projection-inert by design. These events are the accountability half of
		// the log: they say what was decided and what ran, and the observations
		// those actions produced are separate events. Folding them into the world
		// model would double-count.
		return false, nil

	default:
		return false, fmt.Errorf("core: unknown event kind %q — refusing to project an incomplete world model", ev.Kind)
	}
}

// Project rebuilds a world model from an event stream, in order. It is the
// deterministic function the replay contract is stated in terms of: the same
// events in, the same world model out, every time.
func Project(events []Event) (*state.State, error) {
	st := state.New()
	for i, ev := range events {
		if _, err := Apply(st, ev); err != nil {
			return nil, fmt.Errorf("core: project event %d (%s): %w", i, ev.Kind, err)
		}
	}
	return st, nil
}

// -- wire -> state ----------------------------------------------------------

func (a AssetEvent) asset(at time.Time) state.Asset {
	first := a.FirstSeen
	if first.IsZero() {
		first = at
	}
	out := state.Asset{
		ID:        a.ID,
		Type:      a.Type,
		Value:     a.Value,
		FoundBy:   a.FoundBy,
		FirstSeen: first.UTC(),
	}
	if len(a.Attrs) > 0 {
		out.Attrs = make(map[string]string, len(a.Attrs))
		for k, v := range a.Attrs {
			out.Attrs[k] = v
		}
	}
	return out
}

func (f FindingEvent) finding(at time.Time) state.Finding {
	found := f.FoundAt
	if found.IsZero() {
		found = at
	}
	last := f.LastSeen
	if last.IsZero() {
		last = found
	}
	occ := f.Occurrences
	if occ <= 0 {
		occ = 1
	}
	return state.Finding{
		ID:          f.ID,
		Title:       f.Title,
		Severity:    severityValue(f.Severity),
		Target:      f.Target,
		Description: f.Description,
		Evidence:    f.Evidence,
		Tool:        f.Tool,
		Repro:       f.Repro,
		Impact:      f.Impact,
		CVSS:        f.CVSS,
		Param:       f.Param,
		Fingerprint: f.Fingerprint,
		Validated:   f.Validated,
		FoundAt:     found.UTC(),
		LastSeen:    last.UTC(),
		Occurrences: occ,
		Prov:        f.Prov.provenance(found),
	}
}

func (c CredentialEvent) credential(at time.Time) state.Credential {
	found := c.FoundAt
	if found.IsZero() {
		found = at
	}
	// Secret is intentionally left empty: see CredentialEvent's doc comment. The
	// handle travels in Source so a replayed credential can still be matched back
	// to the live one without the log holding the plaintext.
	return state.Credential{
		ID:       c.ID,
		Kind:     state.CredentialKind(c.Kind),
		Username: c.Username,
		Source:   c.Source,
		Target:   c.Target,
		FoundAt:  found.UTC(),
	}
}

func (c CoverageEvent) anchor(at time.Time) state.CoverageAnchor {
	when := c.At
	if when.IsZero() {
		when = at
	}
	return state.CoverageAnchor{
		AssetRef:  c.AssetRef,
		Kind:      state.CoverageKind(c.Kind),
		Ref:       c.Ref,
		Direction: c.Direction,
		Tool:      c.Tool,
		At:        when.UTC(),
	}
}

func (p Prov) provenance(fallback time.Time) state.Provenance {
	when := p.At
	if when.IsZero() {
		when = fallback
	}
	if p.Action == "" && p.Tool == "" && p.Target == "" {
		// Nothing was attributed. Leave it empty so state's own resolver stamps
		// ProvUnattributed, rather than inventing an attribution here.
		return state.Provenance{}
	}
	return state.Provenance{
		Action:  p.Action,
		Tool:    p.Tool,
		Target:  p.Target,
		At:      when.UTC(),
		Derived: p.Derived,
	}
}

// -- state -> wire ----------------------------------------------------------

// AssetEventOf is the wire form of a discovered asset.
func AssetEventOf(a state.Asset) *AssetEvent {
	ev := &AssetEvent{
		ID:        a.ID,
		Type:      a.Type,
		Value:     a.Value,
		FoundBy:   a.FoundBy,
		FirstSeen: a.FirstSeen.UTC(),
	}
	if len(a.Attrs) > 0 {
		ev.Attrs = make(map[string]string, len(a.Attrs))
		for k, v := range a.Attrs {
			ev.Attrs[k] = v
		}
	}
	return ev
}

// FindingEventOf is the wire form of a finding.
func FindingEventOf(f state.Finding) *FindingEvent {
	return &FindingEvent{
		ID:          f.ID,
		Title:       f.Title,
		Severity:    severityName(f.Severity),
		Target:      f.Target,
		Description: f.Description,
		Evidence:    f.Evidence,
		Tool:        f.Tool,
		Repro:       f.Repro,
		Impact:      f.Impact,
		CVSS:        f.CVSS,
		Param:       f.Param,
		Fingerprint: f.Fingerprint,
		Validated:   f.Validated,
		FoundAt:     f.FoundAt.UTC(),
		LastSeen:    f.LastSeen.UTC(),
		Occurrences: f.Occurrences,
		Prov: Prov{
			Action:  f.Prov.Action,
			Tool:    f.Prov.Tool,
			Target:  f.Prov.Target,
			At:      f.Prov.At.UTC(),
			Derived: f.Prov.Derived,
		},
	}
}

// CredentialEventOf is the wire form of a recovered credential. It reads the
// redacted view state.Credential already knows how to produce, so there is
// exactly one place in the tree that decides what a secret looks like on disk.
func CredentialEventOf(c state.Credential) *CredentialEvent {
	red := c.Redacted()
	sha, _ := red["secret_sha256"].(string)
	last4, _ := red["secret_last4"].(string)
	return &CredentialEvent{
		ID:           c.ID,
		Kind:         string(c.Kind),
		Username:     c.Username,
		Target:       c.Target,
		Source:       c.Source,
		SecretSHA256: sha,
		SecretLast4:  last4,
		FoundAt:      c.FoundAt.UTC(),
	}
}

// CoverageEventOf is the wire form of a coverage anchor.
func CoverageEventOf(c state.CoverageAnchor) *CoverageEvent {
	return &CoverageEvent{
		AssetRef:  c.AssetRef,
		Kind:      string(c.Kind),
		Ref:       c.Ref,
		Direction: c.Direction,
		Tool:      c.Tool,
		At:        c.At.UTC(),
	}
}
