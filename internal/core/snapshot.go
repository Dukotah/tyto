package core

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/dukotah/tyto/internal/state"
)

// Snapshot renders a world model as deterministic, sorted, line-oriented text.
//
// It exists because "the projection is deterministic" has to be checkable, and
// state.State is full of maps: Assets(), Graph() and Edges() all iterate map
// order, so two correct projections of the same stream compare unequal if you
// compare them naively. Snapshot is the canonical form two replays are diffed
// in, and it is also what `tyto replay` prints, so the operator-facing output
// and the determinism test are looking at the same thing.
//
// Every field that participates in identity or dedup is included. Timestamps are
// RFC3339 in UTC, which is what makes a clock leak visible instead of invisible:
// if the projection ever read time.Now(), these lines would differ between runs.
func Snapshot(st *state.State) string {
	var b strings.Builder
	if st == nil {
		return "(no state)\n"
	}

	assets := st.Assets()
	lines := make([]string, 0, len(assets))
	for _, a := range assets {
		lines = append(lines, fmt.Sprintf("asset\t%s\t%s\t%s\tfound_by=%s\tfirst_seen=%s\tattrs=%s",
			a.ID, a.Type, a.Value, a.FoundBy, ts(a.FirstSeen), attrs(a.Attrs)))
	}
	writeSorted(&b, lines)

	findings := st.Findings()
	lines = lines[:0]
	for _, f := range findings {
		lines = append(lines, fmt.Sprintf("finding\t%s\t%s\t%s\tvalidated=%t\tocc=%d\tparam=%s\tfp=%s\tfound=%s\tlast=%s\tprov=%s",
			f.Severity.String(), f.Target, f.Title, f.Validated, f.Occurrences, f.Param,
			f.Fingerprint, ts(f.FoundAt), ts(f.LastSeen), prov(f.Prov)))
	}
	writeSorted(&b, lines)

	creds := st.Credentials()
	lines = lines[:0]
	for _, c := range creds {
		lines = append(lines, fmt.Sprintf("credential\t%s\t%s\t%s\tsource=%s\tsecret_present=%t\tfound=%s",
			c.Kind, c.Username, c.Target, c.Source, c.Secret != "", ts(c.FoundAt)))
	}
	writeSorted(&b, lines)

	cov := st.Coverage()
	lines = lines[:0]
	for _, c := range cov {
		lines = append(lines, fmt.Sprintf("coverage\t%s\t%s\t%s\tdir=%s\ttool=%s\tat=%s",
			c.Kind, c.AssetRef, c.Ref, c.Direction, c.Tool, ts(c.At)))
	}
	writeSorted(&b, lines)

	nodes := st.Graph()
	lines = lines[:0]
	for _, n := range nodes {
		lines = append(lines, fmt.Sprintf("node\t%s\t%s\t%s\tparent=%s\tfirst_seen=%s\tprov=%s\tattrs=%s",
			n.Kind, n.Value, n.Key, n.ParentKey, ts(n.FirstSeen), prov(n.Prov), attrs(n.Attrs)))
	}
	writeSorted(&b, lines)

	edges := st.Edges()
	lines = lines[:0]
	for _, e := range edges {
		lines = append(lines, fmt.Sprintf("edge\t%s\t%s\t%s\tfirst_seen=%s\tprov=%s",
			e.Kind, e.FromKey, e.ToKey, ts(e.FirstSeen), prov(e.Prov)))
	}
	writeSorted(&b, lines)

	return b.String()
}

func writeSorted(b *strings.Builder, lines []string) {
	out := make([]string, len(lines))
	copy(out, lines)
	sort.Strings(out)
	for _, l := range out {
		b.WriteString(l)
		b.WriteString("\n")
	}
}

func ts(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func prov(p state.Provenance) string {
	return fmt.Sprintf("%s/%s@%s:%s/derived=%t", p.Action, p.Tool, p.Target, ts(p.At), p.Derived)
}

func attrs(m map[string]string) string {
	if len(m) == 0 {
		return "{}"
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+m[k])
	}
	return "{" + strings.Join(parts, ",") + "}"
}
