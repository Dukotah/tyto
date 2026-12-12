// Package chain models exploitation chains: typed, multi-stage sequences where
// each stage has preconditions, carries state forward, and grants the run new
// CAPABILITIES. It exists because "autonomous pentester" is not a longer list of
// findings — it is the ability to reason over what the run can now DO.
//
// Two deliberate design choices make the numbers this package produces honest:
//
//  1. A capability is only ever recorded when something actually granted it. The
//     ledger does NOT infer "command exec" from a finding whose title says
//     "command injection": a title is a claim, not a capability. Exploit-tier
//     capabilities enter the ledger exactly one way — a chain stage that declared
//     it as a gain ran and succeeded. That is why measured chain depth on the lab
//     stays low, and a low true number is the deliverable.
//
//  2. The capability TIERS are ordered and dependency-checked. A loot capability
//     held with no foothold beneath it is reported but does not raise depth: it
//     means something matched that was never a chain.
//
// The package never relaxes the guard. Execution (see exec.go) CALLS the existing
// guard for every stage, at the moment the stage runs.
package chain

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/dukotah/tyto/internal/state"
)

// Tier is a rung on the capability ladder. The order is the only order the rungs
// can be crossed in: each one's prerequisite is the one below it (TierRecon and
// TierFoothold are the two entry points — an exposed injectable endpoint can be
// reached without reading a topology page first, and pretending otherwise would
// hide real capability).
type Tier int

const (
	// TierNone is for capabilities that are real but cross no rung on their own
	// (a credential in hand is not a session until it is used somewhere).
	TierNone Tier = iota
	TierRecon
	TierFoothold
	TierPrivEsc
	TierLateral
	TierLoot
)

// tierNames is the single source of truth for the ladder: its order IS the
// ladder, and every count derived from tiers derives its total from this slice
// rather than from a hardcoded number.
var tierNames = []string{"none", "recon", "foothold", "priv-esc", "lateral", "loot"}

func (t Tier) String() string {
	if int(t) < 0 || int(t) >= len(tierNames) {
		return "unknown"
	}
	return tierNames[t]
}

// ParseTier resolves a tier name (as String renders it).
func ParseTier(s string) (Tier, error) {
	for i, n := range tierNames {
		if strings.EqualFold(strings.TrimSpace(s), n) {
			return Tier(i), nil
		}
	}
	return TierNone, fmt.Errorf("unknown capability tier %q", s)
}

// Tiers returns the ladder rungs that count toward depth, in order. The maximum
// depth is len(Tiers()) — derived, never written down twice.
func Tiers() []Tier {
	out := make([]Tier, 0, len(tierNames)-1)
	for i := 1; i < len(tierNames); i++ {
		out = append(out, Tier(i))
	}
	return out
}

// MaxDepth is the number of countable rungs, derived from the ladder itself.
func MaxDepth() int { return len(Tiers()) }

// tierRequires names the rung each rung genuinely needs beneath it. TierNone
// means "no prerequisite".
var tierRequires = map[Tier]Tier{
	TierRecon:    TierNone,
	TierFoothold: TierNone,
	TierPrivEsc:  TierFoothold,
	TierLateral:  TierPrivEsc,
	TierLoot:     TierLateral,
}

// Kind is what the run can do, not what was found. These are the verbs planning
// should reason over: "I can execute commands on host X" rather than "there is a
// command-injection finding titled Y".
type Kind string

const (
	// KindEnumerate: the run has mapped a host's surface (assets discovered).
	KindEnumerate Kind = "enumerate"
	// KindCredentialHeld: a secret is in hand. Deliberately TierNone — holding a
	// credential is not the same as having used it. Turning this into a session
	// is item F3 (credential reuse): the `credreuse` adapter demonstrates the
	// credential two-sidedly and writes a state.ProvenSession, and THAT is what
	// grants KindSessionAs below. Holding the secret still grants nothing.
	KindCredentialHeld Kind = "credential_held"
	// KindFileRead: arbitrary-ish file read on the target.
	KindFileRead Kind = "file_read"
	// KindCommandExec: command execution on the target.
	KindCommandExec Kind = "command_exec"
	// KindSessionAs: an authenticated session AS a named subject.
	KindSessionAs Kind = "session_as"
	// KindPrivilegedExec: command execution at a higher privilege than the entry.
	KindPrivilegedExec Kind = "privileged_exec"
	// KindNetworkPivot: reachability into a network segment that was not
	// reachable from the operator's position.
	KindNetworkPivot Kind = "network_pivot"
	// KindDBRead: read access to a database's contents.
	KindDBRead Kind = "db_read"
)

// kindTier maps each capability kind onto the ladder.
var kindTier = map[Kind]Tier{
	KindEnumerate:      TierRecon,
	KindCredentialHeld: TierNone,
	KindFileRead:       TierFoothold,
	KindCommandExec:    TierFoothold,
	KindSessionAs:      TierFoothold,
	KindPrivilegedExec: TierPrivEsc,
	KindNetworkPivot:   TierLateral,
	KindDBRead:         TierLoot,
}

// Kinds returns every known capability kind, sorted, so callers (and the
// totality tests) enumerate them from this map instead of a copy of the list.
func Kinds() []Kind {
	out := make([]Kind, 0, len(kindTier))
	for k := range kindTier {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// TierOf returns a kind's ladder rung, and false for an unknown kind. Unknown
// kinds are TierNone: an unrecognised capability can never raise depth.
func TierOf(k Kind) (Tier, bool) {
	t, ok := kindTier[k]
	return t, ok
}

// Capability is one thing the run can now do, with the provenance that granted
// it. Subject is the "as user X" half of a session; Target is where the
// capability applies.
type Capability struct {
	Kind     Kind      `json:"kind"`
	Target   string    `json:"target,omitempty"`
	Subject  string    `json:"subject,omitempty"`
	Tier     string    `json:"tier"`
	Source   string    `json:"source"` // chain stage id, or "state:assets"
	Note     string    `json:"note,omitempty"`
	GainedAt time.Time `json:"gained_at"`
}

// key dedupes a capability by what it IS, not by who granted it: re-proving
// command exec on the same host twice is one capability.
func (c Capability) key() string {
	return strings.ToLower(string(c.Kind) + "\x00" + c.Target + "\x00" + c.Subject)
}

// Requirement is a precondition on a capability. An empty Target matches a
// capability on any target ("I can exec somewhere"); a set Target demands the
// capability on that exact target.
type Requirement struct {
	Kind    Kind   `json:"kind"`
	Target  string `json:"target,omitempty"`
	Subject string `json:"subject,omitempty"`
}

func (r Requirement) String() string {
	s := string(r.Kind)
	if r.Subject != "" {
		s += " as " + r.Subject
	}
	if r.Target != "" {
		s += " on " + r.Target
	}
	return s
}

// Ledger is what the run can do. It is append-only on purpose: a capability is
// a fact about the past, and quietly dropping one would make a chain's recorded
// preconditions unreproducible.
type Ledger struct {
	caps []Capability
	seen map[string]bool
}

// NewLedger returns an empty ledger.
func NewLedger() *Ledger { return &Ledger{seen: make(map[string]bool)} }

// Grant records a capability. It returns false if the capability was already
// held (same kind/target/subject), so a caller can tell a real gain from a
// repeat. An unknown kind is still recorded — with TierNone, so it cannot raise
// depth — because silently discarding it would lose the provenance.
func (l *Ledger) Grant(c Capability) bool {
	if l.seen == nil {
		l.seen = make(map[string]bool)
	}
	if c.GainedAt.IsZero() {
		c.GainedAt = time.Now().UTC()
	}
	t, _ := TierOf(c.Kind)
	c.Tier = t.String()
	k := c.key()
	if l.seen[k] {
		return false
	}
	l.seen[k] = true
	l.caps = append(l.caps, c)
	return true
}

// Capabilities returns a snapshot in grant order.
func (l *Ledger) Capabilities() []Capability {
	out := make([]Capability, len(l.caps))
	copy(out, l.caps)
	return out
}

// Has reports whether a requirement is satisfied by something in the ledger.
func (l *Ledger) Has(r Requirement) bool {
	for _, c := range l.caps {
		if c.Kind != r.Kind {
			continue
		}
		if r.Target != "" && !strings.EqualFold(r.Target, c.Target) {
			continue
		}
		if r.Subject != "" && !strings.EqualFold(r.Subject, c.Subject) {
			continue
		}
		return true
	}
	return false
}

// Missing returns the requirements the ledger does NOT satisfy, in order. An
// empty result means every precondition is met.
func (l *Ledger) Missing(reqs []Requirement) []Requirement {
	var out []Requirement
	for _, r := range reqs {
		if !l.Has(r) {
			out = append(out, r)
		}
	}
	return out
}

// TiersHeld returns the set of rungs for which the ledger holds at least one
// capability — before the dependency check.
func (l *Ledger) TiersHeld() map[Tier]bool {
	held := make(map[Tier]bool)
	for _, c := range l.caps {
		if t, ok := TierOf(c.Kind); ok && t != TierNone {
			held[t] = true
		}
	}
	return held
}

// Rung is one rung of the measured ladder, as the benchmark and the report show it.
type Rung struct {
	Tier string `json:"tier"`
	// Held is true when the ledger has a capability at this rung.
	Held bool `json:"held"`
	// Requires names the rung this one needs beneath it ("" for an entry rung).
	Requires string `json:"requires,omitempty"`
	// Counted is Held AND every transitively required rung held. Only counted
	// rungs raise depth.
	Counted bool `json:"counted"`
}

// Depth is the honest chain depth: how many capability tiers the run actually
// crossed, where a rung counts only if everything it depends on was crossed too.
// It returns the depth, the maximum (derived from the ladder), and the per-rung
// detail including any rung that is held but BLOCKED by a missing prerequisite.
func (l *Ledger) Depth() (int, int, []Rung) {
	held := l.TiersHeld()
	var satisfied func(t Tier, seen map[Tier]bool) bool
	satisfied = func(t Tier, seen map[Tier]bool) bool {
		need, ok := tierRequires[t]
		if !ok || need == TierNone {
			return true
		}
		if seen[t] { // a malformed ladder must not hang the caller
			return false
		}
		seen[t] = true
		return held[need] && satisfied(need, seen)
	}
	depth := 0
	rungs := make([]Rung, 0, MaxDepth())
	for _, t := range Tiers() {
		r := Rung{Tier: t.String(), Held: held[t]}
		if need := tierRequires[t]; need != TierNone {
			r.Requires = need.String()
		}
		r.Counted = r.Held && satisfied(t, make(map[Tier]bool))
		if r.Counted {
			depth++
		}
		rungs = append(rungs, r)
	}
	return depth, MaxDepth(), rungs
}

// LedgerFromState seeds a ledger from the run's own typed knowledge — and only
// from TYPED knowledge. Two derivations, both facts rather than readings:
//
//   - an asset discovered on a host => KindEnumerate on that host (the run has
//     in fact enumerated it);
//   - a recovered credential => KindCredentialHeld (TierNone, so it raises
//     nothing) naming the subject and target it belongs to.
//
// Nothing is derived from a finding's title, description or evidence. A
// "Remote command execution" finding does not grant KindCommandExec here: the
// run has to have executed something through a chain stage for that.
func LedgerFromState(st *state.State) *Ledger {
	l := NewLedger()
	if st == nil {
		return l
	}
	hosts := make(map[string]time.Time)
	for _, a := range st.Assets() {
		h := hostOf(a)
		if h == "" {
			continue
		}
		if at, ok := hosts[h]; !ok || a.FirstSeen.Before(at) {
			hosts[h] = a.FirstSeen
		}
	}
	keys := make([]string, 0, len(hosts))
	for h := range hosts {
		keys = append(keys, h)
	}
	sort.Strings(keys)
	for _, h := range keys {
		l.Grant(Capability{Kind: KindEnumerate, Target: h, Source: "state:assets",
			Note: "assets discovered on this host", GainedAt: hosts[h]})
	}
	for _, c := range st.Credentials() {
		l.Grant(Capability{Kind: KindCredentialHeld, Target: c.Target, Subject: c.Username,
			Source:   "state:credentials",
			Note:     "secret in hand (" + string(c.Kind) + "); not a session until it is used",
			GainedAt: c.FoundAt})
	}
	// A session capability from a DEMONSTRATED session, and only from one (item
	// F3). state.ProvenSession is written by a prover that ran both sides — the
	// credential and a deliberately-wrong control — and observed the difference
	// on a protected resource. That is the typed fact; the finding its adapter
	// also wrote is NOT consulted here, and could not be: a title is untrusted
	// text, and "Authenticated session established" is a sentence an adapter
	// prints about a login the target rejected. That is how a failed login once
	// got credited with a session on this very tree.
	for _, p := range st.ProvenSessions() {
		l.Grant(Capability{Kind: KindSessionAs, Target: p.Target, Subject: p.Username,
			Source:   "state:proven_sessions",
			Note:     "a credential this run captured was shown to open a session: " + p.Discriminator,
			GainedAt: p.At})
	}
	return l
}

// hostOf reduces an asset to the host its capability applies to.
func hostOf(a *state.Asset) string {
	if a == nil {
		return ""
	}
	v := strings.TrimSpace(a.Value)
	if v == "" {
		return ""
	}
	if i := strings.Index(v, "://"); i >= 0 {
		v = v[i+3:]
	}
	if i := strings.IndexAny(v, "/?#"); i >= 0 {
		v = v[:i]
	}
	if i := strings.LastIndex(v, ":"); i > 0 && !strings.Contains(v[i+1:], "]") {
		v = v[:i]
	}
	return strings.ToLower(strings.Trim(v, "[]"))
}
