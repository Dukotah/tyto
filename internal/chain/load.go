package chain

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// This file is the loading surface a DRIVER needs, as against the single
// on-disk read a test needs. `Load(path)` already lives in chain.go and still
// owns reading one file; what was missing is everything around it:
//
//   - LoadBytes, because an MCP driver hands over a chain as JSON it composed in
//     its own context, with no file anywhere. Without it the only way to dispatch
//     a model-authored chain would be to write it to a temp file first, which
//     makes the chain's provenance a side effect of the filesystem.
//   - Discover, because `tyto chain list` has to find chains without being told
//     their names, and an operator who cannot list the chains cannot run one.
//
// Both go through Validate before returning, for the same reason Load does: a
// malformed chain must fail at the boundary, not at the stage that trips over
// it. A chain naming an unknown capability kind would otherwise reach the
// executor and be discovered three stages in, after two stages had already run.

// LoadBytes parses and validates a chain from JSON already in memory. src names
// where the bytes came from (a path, "inline", an MCP tool name) and appears in
// the error, so a parse failure says which chain was bad.
//
// It accepts either shape a caller is likely to have:
//
//	{"id": "...", "name": "...", "stages": [ ... ]}   a whole chain
//	[ {stage}, {stage} ]                             just the stages
//
// The bare-array form exists for the MCP driver: a model composing a chain in
// conversation writes the stages, and an id/name it had to invent to satisfy the
// parser would be noise in the ledger. The caller supplies those instead.
func LoadBytes(src, id, name string, b []byte) (*Chain, error) {
	trimmed := strings.TrimSpace(string(b))
	if trimmed == "" {
		return nil, fmt.Errorf("chain %s: empty", src)
	}

	var c Chain
	if strings.HasPrefix(trimmed, "[") {
		var stages []*Stage
		if err := json.Unmarshal(b, &stages); err != nil {
			return nil, fmt.Errorf("parse chain %s: %w", src, err)
		}
		c = Chain{ID: id, Name: name, Stages: stages}
	} else {
		if err := json.Unmarshal(b, &c); err != nil {
			return nil, fmt.Errorf("parse chain %s: %w", src, err)
		}
		// An explicit id/name from the caller wins only where the document is
		// silent: a chain file that names itself keeps its own identity, because
		// that identity is what the audit log and the ledger attribute stages to.
		if strings.TrimSpace(c.ID) == "" {
			c.ID = id
		}
		if strings.TrimSpace(c.Name) == "" {
			c.Name = name
		}
	}

	if c.CreatedAt.IsZero() {
		c.CreatedAt = time.Now().UTC()
	}
	if c.Carried == nil {
		c.Carried = map[string]string{}
	}
	if c.MaxDepth == 0 {
		c.MaxDepth = MaxDepth()
	}
	for _, s := range c.Stages {
		if s != nil && s.Status == "" {
			s.Status = StatusPending
		}
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// Listing is one discovered chain file, summarized without executing anything.
type Listing struct {
	Path   string   `json:"path"`
	ID     string   `json:"id"`
	Name   string   `json:"name"`
	Stages int      `json:"stages"`
	Tools  []string `json:"tools"`
	// Err is the reason this file could not be loaded, or "". A chain that does
	// not parse is still LISTED, with its reason: silently omitting it is how an
	// operator comes to believe a chain they wrote does not exist.
	Err string `json:"error,omitempty"`
}

// Discover summarizes every *.json chain in dir, sorted by path. A file that is
// not a chain at all (any other JSON document) is skipped; a file that looks
// like a chain and fails Validate is listed with its error.
func Discover(dir string) ([]Listing, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []Listing
	for _, e := range entries {
		if e.IsDir() || !strings.EqualFold(filepath.Ext(e.Name()), ".json") {
			continue
		}
		path := filepath.Join(dir, e.Name())
		c, lerr := Load(path)
		if lerr != nil {
			// Distinguish "not a chain" from "a broken chain". A JSON document
			// with no stages key is somebody else's file and does not belong in
			// a chain listing; anything that parsed far enough to be a chain and
			// then failed is the operator's problem and must be surfaced.
			b, rerr := os.ReadFile(path)
			if rerr != nil || !json.Valid(b) || !strings.Contains(string(b), `"stages"`) {
				continue
			}
			out = append(out, Listing{Path: path, Err: lerr.Error()})
			continue
		}
		l := Listing{Path: path, ID: c.ID, Name: c.Name, Stages: len(c.Stages)}
		seen := map[string]bool{}
		for _, s := range c.Stages {
			if t := strings.TrimSpace(s.Action.Tool); t != "" && !seen[t] {
				seen[t] = true
				l.Tools = append(l.Tools, t)
			}
		}
		out = append(out, l)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}
