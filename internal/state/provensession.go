package state

import (
	"sync"
	"time"
)

// ProvenSession is the TYPED FACT that a credential this run holds was
// DEMONSTRATED to open an authenticated session somewhere (item F3).
//
// WHY IT IS A SEPARATE FACT FROM A CREDENTIAL AND FROM A FINDING.
//
//   - A Credential is a secret in hand. Holding one is not a session, which is
//     why chain.KindCredentialHeld sits at TierNone.
//   - A Finding is a claim written in prose. The capability ledger refuses to
//     read capabilities out of finding titles, and that refusal is load-bearing:
//     a title is untrusted, quarantined text and "Authenticated session
//     established" is a sentence an adapter can print about a login the target
//     rejected. That already happened here.
//
// So the ledger needs a fact it can grant a session capability from, and this
// is it: a record written only by a prover that ran a TWO-SIDED test — the
// credential, and a deliberately-wrong control credential — and observed the
// difference in the direction the vulnerability predicts. Discriminator records
// what that difference WAS, in the prover's own words, so an operator reading
// the ledger can see why the run believes it.
//
// NOTHING SECRET IS STORED. No password, no cookie, no bearer token: a session
// capability is the fact that the door opened, and the key is already held in
// the quarantined Credential. CredHandle is the credential's non-reversible
// handle (Credential.Handle), which is how a report, an audit record or an
// approval prompt names WHICH credential opened the door without carrying it.
type ProvenSession struct {
	Username string `planner:"quarantined"`
	// Target is the host the session is on (host or host:port stripped to host
	// by the caller), which is what a capability requirement matches.
	Target string `planner:"quarantined"`
	// Surface is the auth surface that accepted the credential.
	Surface string `planner:"quarantined"`
	// Protected is the resource whose state PROVED it: reachable with this
	// credential's session and denied without it.
	Protected string `planner:"quarantined"`
	// CredHandle names the credential, non-reversibly (Credential.Handle).
	CredHandle string `planner:"quarantined"`
	// Discriminator is the two-sided evidence in one line: what the valid
	// attempt got, what the wrong-credential control got.
	Discriminator string `planner:"quarantined"`
	// Tool and Action attribute the proof.
	Tool   string `planner:"quarantined"`
	Action string `planner:"quarantined"`
	At     time.Time
}

// sessionStore is embedded into State. Guarded by its own mutex, like credStore.
type sessionStore struct {
	mu   sync.Mutex
	keys map[string]bool
	list []ProvenSession
}

// AddProvenSession records a demonstrated session, deduped by
// (username, target, surface). Returns true if it was new.
func (s *State) AddProvenSession(p ProvenSession) bool {
	s.provenSessions.mu.Lock()
	defer s.provenSessions.mu.Unlock()
	if s.provenSessions.keys == nil {
		s.provenSessions.keys = make(map[string]bool)
	}
	key := p.Username + "\x00" + p.Target + "\x00" + p.Surface
	if s.provenSessions.keys[key] {
		return false
	}
	s.provenSessions.keys[key] = true
	if p.At.IsZero() {
		p.At = time.Now().UTC()
	}
	s.provenSessions.list = append(s.provenSessions.list, p)
	return true
}

// ProvenSessions returns a snapshot of demonstrated sessions, in record order.
func (s *State) ProvenSessions() []ProvenSession {
	s.provenSessions.mu.Lock()
	defer s.provenSessions.mu.Unlock()
	out := make([]ProvenSession, len(s.provenSessions.list))
	copy(out, s.provenSessions.list)
	return out
}
