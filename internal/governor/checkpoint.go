package governor

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// Checkpoint is what a stopped unattended run leaves behind so the next one
// picks up instead of starting over.
//
// It deliberately does NOT re-implement resume. internal/hunt is already a pure,
// idempotent function of (state, scope, done): any action whose canonical key is
// in done is skipped. So the checkpoint's whole job is to carry that key set
// plus the counters the budget needs in order to keep its promise across
// restarts — a resumed run must not get a fresh request allowance.
type Checkpoint struct {
	EngagementID string `json:"engagement_id"`
	// DoneKeys are canonical action keys already completed. Fed straight back to
	// hunt.Plan's `done` set.
	DoneKeys []string `json:"done_keys"`
	// Requests is the total requests charged so far, ACROSS resumes.
	Requests int64 `json:"requests"`
	// Elapsed is wall-clock time spent so far, across resumes.
	Elapsed time.Duration `json:"elapsed_ns"`
	// Hosts is the per-host request count so far.
	Hosts map[string]int64 `json:"hosts,omitempty"`
	// StoppedBecause is the reason the previous leg ended, or "" if it finished.
	StoppedBecause string `json:"stopped_because,omitempty"`
	// WrittenAt is when this checkpoint was written (UTC, RFC3339).
	WrittenAt string `json:"written_at"`
}

// Spent returns the budget already consumed by prior legs, as caps to subtract.
func (c Checkpoint) Spent() (requests int64, elapsed time.Duration) {
	return c.Requests, c.Elapsed
}

// Remaining returns the caps a resumed leg should run under, given the original
// budget: the request and wall-clock allowances are reduced by what prior legs
// already spent, so "cap the weekend at 5000 requests" survives three restarts.
// ok is false when the budget is already exhausted.
func (c Checkpoint) Remaining(original Caps) (Caps, bool) {
	out := original
	if original.MaxRequests > 0 {
		out.MaxRequests = original.MaxRequests - c.Requests
		if out.MaxRequests <= 0 {
			return out, false
		}
	}
	if original.Wall > 0 {
		out.Wall = original.Wall - c.Elapsed
		if out.Wall <= 0 {
			return out, false
		}
	}
	return out, true
}

// Checkpoint snapshots the governor's counters together with the completed
// action keys and the prior legs' spend, ready to be written.
func (g *Governor) Checkpoint(engagementID string, doneKeys []string, prior Checkpoint) Checkpoint {
	reason, _ := g.Stopped()
	keys := append([]string(nil), doneKeys...)
	sort.Strings(keys)
	hosts := g.Hosts()
	for h, n := range prior.Hosts {
		hosts[h] += n
	}
	return Checkpoint{
		EngagementID:   engagementID,
		DoneKeys:       keys,
		Requests:       prior.Requests + g.Requests(),
		Elapsed:        prior.Elapsed + g.Elapsed(),
		Hosts:          hosts,
		StoppedBecause: reason,
		WrittenAt:      g.now().UTC().Format(time.RFC3339),
	}
}

// WriteCheckpoint writes c to path atomically (temp file plus rename), because a
// checkpoint truncated by the very hang the deadman just caught is worse than no
// checkpoint at all.
func WriteCheckpoint(path string, c Checkpoint) error {
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return fmt.Errorf("governor: encode checkpoint: %w", err)
	}
	data = append(data, '\n')
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("governor: checkpoint dir: %w", err)
		}
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return fmt.Errorf("governor: write checkpoint: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("governor: commit checkpoint: %w", err)
	}
	return nil
}

// LoadCheckpoint reads a checkpoint. A missing file is not an error: it is the
// first leg of a run, and ok is false.
func LoadCheckpoint(path string) (Checkpoint, bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return Checkpoint{}, false, nil
		}
		return Checkpoint{}, false, fmt.Errorf("governor: read checkpoint: %w", err)
	}
	var c Checkpoint
	if err := json.Unmarshal(data, &c); err != nil {
		return Checkpoint{}, false, fmt.Errorf("governor: parse checkpoint %s: %w", path, err)
	}
	return c, true, nil
}
