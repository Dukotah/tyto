package rewrite

import (
	"fmt"
	"os"
)

// Load reads and compiles a rule file.
func Load(path string) (*Engine, error) {
	b, err := os.ReadFile(path) //nolint:gosec // an operator-supplied rules path
	if err != nil {
		return nil, fmt.Errorf("rewrite rules: %w", err)
	}
	eng, err := Parse(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return eng, nil
}
