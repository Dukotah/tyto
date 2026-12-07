package remoteshell

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sort"
	"sync"
)

// Manager holds the open sessions for a run, by name.
//
// It is the only thing that creates a session, which is what makes the
// host-binding rule enforceable: a session's Host is set from the Spec at open
// time and nothing can change it afterwards. The adapter checks an action's
// target against Session.Info().Host before it runs anything, so a session
// opened against a host the guard allowed cannot later be pointed somewhere
// the guard never saw.
type Manager struct {
	mu   sync.Mutex
	sess map[string]Session
	// Transports is the transport set, by name. Injected so a test can supply
	// its own and so an operator build can omit one.
	Transports map[string]Transport
	// Limit caps how many sessions may be open at once. Zero means 16: a
	// bound exists because every session is a held connection and a file
	// descriptor on the operator's box, and a planner in a loop should hit a
	// refusal rather than exhaust the process.
	Limit int
}

// DefaultLimit is the open-session ceiling when Manager.Limit is zero.
const DefaultLimit = 16

// NewManager returns a manager with the real transports wired.
func NewManager() *Manager {
	return &Manager{
		sess: map[string]Session{},
		Transports: map[string]Transport{
			"ssh":   SSHTransport{},
			"local": LocalTransport{},
		},
	}
}

// Open starts a session and registers it under spec.Name.
//
// Opening a session that already exists is an error rather than a silent
// replacement: a chain that re-opens "edge" halfway through would otherwise
// lose the state every later stage assumes, and the stage that depended on it
// would fail somewhere else entirely.
func (m *Manager) Open(ctx context.Context, spec Spec) (Session, error) {
	if spec.Name == "" {
		return nil, fmt.Errorf("a session needs a name")
	}
	m.mu.Lock()
	if m.sess == nil {
		m.sess = map[string]Session{}
	}
	if _, exists := m.sess[spec.Name]; exists {
		m.mu.Unlock()
		return nil, fmt.Errorf("session %q is already open (close it first, or use another name)", spec.Name)
	}
	limit := m.Limit
	if limit <= 0 {
		limit = DefaultLimit
	}
	if len(m.sess) >= limit {
		m.mu.Unlock()
		return nil, fmt.Errorf("too many open sessions (%d); close one first", limit)
	}
	m.mu.Unlock()

	nonce, err := newNonce()
	if err != nil {
		return nil, err
	}

	var s Session
	switch spec.Transport {
	case "inject":
		is, err := NewInjectSession(spec, nonce)
		if err != nil {
			return nil, err
		}
		// Prove the injection point actually runs commands before calling this
		// a session. An open session that cannot execute is worse than a
		// failure to open: a later stage reads the failure as "the command did
		// not work here" instead of "there was never a shell".
		if _, err := is.Run(ctx, "printf open"); err != nil {
			return nil, fmt.Errorf("inject: opening session %q: %w", spec.Name, err)
		}
		s = is
	default:
		t, ok := m.Transports[spec.Transport]
		if !ok {
			return nil, fmt.Errorf("unknown shell transport %q (have: %s)", spec.Transport, m.transportNames())
		}
		st, d, err := t.Dial(ctx, spec)
		if err != nil {
			return nil, err
		}
		f, err := newFramed(ctx, spec, st, d, nonce)
		if err != nil {
			return nil, fmt.Errorf("opening session %q: %w", spec.Name, err)
		}
		s = f
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.sess[spec.Name]; exists {
		// Lost a race with another Open of the same name: close the loser
		// rather than leak its connection.
		_ = s.Close()
		return nil, fmt.Errorf("session %q is already open", spec.Name)
	}
	m.sess[spec.Name] = s
	return s, nil
}

// Get returns an open session by name.
func (m *Manager) Get(name string) (Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sess[name]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrNoSession, name)
	}
	return s, nil
}

// Close closes one session and forgets it.
func (m *Manager) Close(name string) error {
	m.mu.Lock()
	s, ok := m.sess[name]
	delete(m.sess, name)
	m.mu.Unlock()
	if !ok {
		return fmt.Errorf("%w: %q", ErrNoSession, name)
	}
	return s.Close()
}

// CloseAll closes every session. The engine calls it on shutdown so a run
// cannot leave a shell open on a client's host after the operator has gone
// home — which is both a hygiene problem and, on a real engagement, a finding
// against yourself.
func (m *Manager) CloseAll() {
	m.mu.Lock()
	all := make([]Session, 0, len(m.sess))
	for _, s := range m.sess {
		all = append(all, s)
	}
	m.sess = map[string]Session{}
	m.mu.Unlock()
	for _, s := range all {
		_ = s.Close()
	}
}

// List describes every open session, sorted by name.
func (m *Manager) List() []Info {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Info, 0, len(m.sess))
	for _, s := range m.sess {
		out = append(out, s.Info())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (m *Manager) transportNames() string {
	names := make([]string, 0, len(m.Transports)+1)
	for n := range m.Transports {
		names = append(names, n)
	}
	names = append(names, "inject")
	sort.Strings(names)
	return joinComma(names)
}

func joinComma(v []string) string {
	out := ""
	for i, s := range v {
		if i > 0 {
			out += ", "
		}
		out += s
	}
	return out
}

// newNonce makes the per-session framing marker unpredictable, so output a
// command happens to contain cannot end a read early.
func newNonce() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generating a session marker: %w", err)
	}
	return hex.EncodeToString(b), nil
}
