package session

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// file is the on-disk shape: a top-level `sessions:` list.
type file struct {
	Sessions []*Session `yaml:"sessions"`
}

// Parse compiles a sessions file.
func Parse(b []byte) (*Manager, error) {
	var f file
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true) // a misspelled key is a probe that silently never runs
	if err := dec.Decode(&f); err != nil && err != io.EOF {
		return nil, fmt.Errorf("parse sessions: %w", err)
	}
	if len(f.Sessions) == 0 {
		return nil, fmt.Errorf("parse sessions: no sessions found (expected a top-level `sessions:` list)")
	}
	return New(f.Sessions...)
}

// Load reads and compiles a sessions file. The file holds live credentials, so
// a world- or group-readable one is refused: a session file is a secret.
func Load(path string) (*Manager, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("sessions: %w", err)
	}
	if mode := info.Mode().Perm(); mode&0o077 != 0 {
		return nil, fmt.Errorf("sessions: %s is mode %#o and holds live credentials; chmod 600 it", path, mode)
	}
	b, err := os.ReadFile(path) //nolint:gosec // an operator-supplied sessions path
	if err != nil {
		return nil, fmt.Errorf("sessions: %w", err)
	}
	m, err := Parse(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return m, nil
}

// Annotate prefixes a tool's output with a dead-session warning, so a
// clean-but-empty result reads as "we were not authenticated" instead of
// "nothing found". It is the whole point of item E6 at the result level.
func Annotate(output string, st Status) string {
	warn := fmt.Sprintf("SESSION DEAD (%s @ %s): %s — UNAUTHENTICATED result; empty findings here prove nothing.",
		st.Name, st.Host, st.Reason)
	if strings.TrimSpace(output) == "" {
		return warn
	}
	return warn + "\n" + output
}
