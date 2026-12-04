package governor

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Digest is the thing I read on Saturday morning.
//
// An unattended run's deliverable is not its exit code, which nobody saw. It is
// a short honest account of four things: what ran, what it found, what it cost,
// and what it did NOT finish. The last one matters most — a digest that omits
// unfinished work reads like completion, and the next run then starts from the
// wrong assumption.
type Digest struct {
	EngagementID string
	Program      string
	Mode         string
	StartedAt    time.Time
	Elapsed      time.Duration
	Caps         Caps
	Requests     int64
	Hosts        map[string]int64
	// StoppedBecause is the cap or signal that ended the run, "" if it ran out
	// of work (the good ending).
	StoppedBecause string
	// Findings are the submission-grade counts by tier, pre-rendered by the
	// caller (internal/bounty already tiers them).
	Findings map[string]int
	// Unfinished names work the run knew about and did not reach.
	Unfinished []string
	// Marker is the identifying header set every request carried.
	Marker string
	// CheckpointPath is where to resume from.
	CheckpointPath string
}

// Completed reports whether the run ended by exhausting its work rather than by
// hitting a cap.
func (d Digest) Completed() bool { return strings.TrimSpace(d.StoppedBecause) == "" }

// Markdown renders the digest. Deterministic: maps are rendered in sorted order,
// so two digests over the same facts are byte-identical and diffable.
func (d Digest) Markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Unattended run digest — %s\n\n", d.EngagementID)
	if d.Program != "" {
		fmt.Fprintf(&b, "**Program:** %s  \n", d.Program)
	}
	if d.Mode != "" {
		fmt.Fprintf(&b, "**Mode:** %s  \n", d.Mode)
	}
	if !d.StartedAt.IsZero() {
		fmt.Fprintf(&b, "**Started:** %s  \n", d.StartedAt.UTC().Format(time.RFC3339))
	}
	fmt.Fprintf(&b, "**Ran for:** %s  \n", d.Elapsed.Round(time.Second))
	if d.Marker != "" {
		fmt.Fprintf(&b, "**Every request carried:** %s  \n", d.Marker)
	}
	if d.Completed() {
		fmt.Fprintf(&b, "**Ended:** work exhausted (no cap hit)\n")
	} else {
		fmt.Fprintf(&b, "**Ended:** %s\n", d.StoppedBecause)
	}

	fmt.Fprintf(&b, "\n## What it cost\n\n")
	fmt.Fprintf(&b, "- budget: %s\n", d.Caps.Summary())
	fmt.Fprintf(&b, "- requests: %d\n", d.Requests)
	fmt.Fprintf(&b, "- hosts touched: %d\n", len(d.Hosts))

	fmt.Fprintf(&b, "\n## What ran\n\n")
	if len(d.Hosts) == 0 {
		fmt.Fprintf(&b, "No outbound requests were made.\n")
	} else {
		for _, h := range sortedKeys(d.Hosts) {
			fmt.Fprintf(&b, "- %s — %d request(s)\n", h, d.Hosts[h])
		}
	}

	fmt.Fprintf(&b, "\n## What it found\n\n")
	if len(d.Findings) == 0 {
		fmt.Fprintf(&b, "Nothing submission-grade.\n")
	} else {
		for _, k := range sortedIntKeys(d.Findings) {
			fmt.Fprintf(&b, "- %s: %d\n", k, d.Findings[k])
		}
	}

	fmt.Fprintf(&b, "\n## What it did NOT finish\n\n")
	if len(d.Unfinished) == 0 {
		if d.Completed() {
			fmt.Fprintf(&b, "Nothing outstanding.\n")
		} else {
			fmt.Fprintf(&b, "Unknown — the run was cut short before it could account for remaining work.\n")
		}
	} else {
		for _, u := range d.Unfinished {
			fmt.Fprintf(&b, "- %s\n", u)
		}
	}
	if d.CheckpointPath != "" {
		fmt.Fprintf(&b, "\nResume with the checkpoint at `%s`.\n", d.CheckpointPath)
	}
	return b.String()
}

// WriteDigest writes the rendered digest to path.
func WriteDigest(path string, d Digest) error {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("governor: digest dir: %w", err)
		}
	}
	if err := os.WriteFile(path, []byte(d.Markdown()), 0o644); err != nil {
		return fmt.Errorf("governor: write digest: %w", err)
	}
	return nil
}

func sortedKeys(m map[string]int64) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedIntKeys(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
