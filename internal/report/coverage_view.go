package report

import (
	"fmt"
	"strings"
	"time"

	"github.com/dukotah/tyto/internal/state"
)

// The coverage section (item C3)
// ------------------------------
// "What did we test, with what, and when" is a question a client asks and a
// retest depends on, and before the coverage ledger the only answer was the
// run's console output. This projects state's ledger into the report so the
// answer ships with the deliverable — and so the benchmark can read coverage
// from a persisted fact instead of scraping stdout.
//
// It is derived entirely from the ledger (state.CoverageByAsset /
// state.CoverageLedger / state.UntestedAssets); the report computes no coverage
// of its own, so the report and tyto_state can never disagree.

// CoverageView is the report-facing projection of the coverage ledger.
type CoverageView struct {
	// GraphAssets is the normalized surface (graph nodes that are a testable
	// asset); Checked and Untested split it.
	GraphAssets int `json:"graph_assets"`
	Checked     int `json:"checked"`
	Untested    int `json:"untested"`
	// Anchors is the number of ledger rows, Tools the distinct tools that
	// checked anything, CheckedRefs every distinct reference the ledger
	// touched (including bare target strings with no graph node).
	Anchors     int `json:"anchors"`
	Tools       int `json:"tools"`
	CheckedRefs int `json:"checked_refs"`
	// PerAsset is the per-asset rollup, sorted by asset reference.
	PerAsset []AssetCoverageView `json:"per_asset,omitempty"`
	// NeverTested names the surface nothing in the ledger touched — the whole
	// point of the ledger, so it is carried explicitly rather than left to the
	// reader to subtract.
	NeverTested []UntestedAssetView `json:"never_tested,omitempty"`
}

// AssetCoverageView is one asset's coverage row.
type AssetCoverageView struct {
	Asset      string    `json:"asset"`
	Actions    int       `json:"actions"`
	Findings   int       `json:"findings"`
	Tools      []string  `json:"tools,omitempty"`
	Directions []string  `json:"directions,omitempty"`
	First      time.Time `json:"first_checked,omitempty"`
	Last       time.Time `json:"last_checked,omitempty"`
}

// UntestedAssetView is one never-checked asset, with the action that discovered
// it — because "we found this and never tested it" is the actionable form.
type UntestedAssetView struct {
	Kind    string `json:"kind"`
	Value   string `json:"value"`
	FoundBy string `json:"found_by,omitempty"`
	// Confidence is the grade of the fact that this asset EXISTS (item C6): an
	// inferred asset that was never tested is a weaker gap than an observed
	// one, and a reader deciding what to chase needs the difference.
	Confidence string `json:"confidence,omitempty"`
}

// BuildCoverage projects the ledger for one engagement's state.
func BuildCoverage(st *state.State) CoverageView {
	s := st.CoverageLedger()
	cv := CoverageView{
		GraphAssets: s.GraphAssets, Checked: s.Checked, Untested: s.Untested,
		Anchors: s.Anchors, Tools: s.Tools, CheckedRefs: s.CheckedRefs,
	}
	for _, row := range st.CoverageByAsset() {
		cv.PerAsset = append(cv.PerAsset, AssetCoverageView{
			Asset: row.AssetRef, Actions: row.Actions, Findings: row.Findings,
			Tools: row.Tools, Directions: row.Directions,
			First: row.First, Last: row.Last,
		})
	}
	for _, n := range st.UntestedAssets() {
		cv.NeverTested = append(cv.NeverTested, UntestedAssetView{
			Kind: string(n.Kind), Value: n.Value, FoundBy: n.Prov.Action,
			Confidence: string(n.Prov.Confidence()),
		})
	}
	return cv
}

// writeCoverage renders the coverage section as Markdown. It emits nothing when
// the ledger is empty, so a report from a run that recorded no coverage is
// unchanged.
func writeCoverage(b *strings.Builder, cv *CoverageView) {
	if cv == nil || cv.Anchors == 0 {
		return
	}
	fmt.Fprintf(b, "## Coverage\n\n")
	fmt.Fprintf(b, "- Surface checked: %d of %d known asset(s); %d never tested\n",
		cv.Checked, cv.GraphAssets, cv.Untested)
	fmt.Fprintf(b, "- Ledger: %d check(s) recorded by %d tool(s) across %d asset reference(s)\n\n",
		cv.Anchors, cv.Tools, cv.CheckedRefs)
	for _, row := range cv.PerAsset {
		fmt.Fprintf(b, "- `%s` — %d action(s), %d finding(s)", row.Asset, row.Actions, row.Findings)
		if len(row.Tools) > 0 {
			fmt.Fprintf(b, "; tools: %s", strings.Join(row.Tools, ", "))
		}
		if !row.Last.IsZero() {
			fmt.Fprintf(b, "; last checked %s", row.Last.UTC().Format(time.RFC3339))
		}
		b.WriteByte('\n')
	}
	if len(cv.NeverTested) > 0 {
		fmt.Fprintf(b, "\n**Never tested (%d):**\n", len(cv.NeverTested))
		for _, n := range cv.NeverTested {
			fmt.Fprintf(b, "- %s `%s`", n.Kind, n.Value)
			if n.FoundBy != "" {
				fmt.Fprintf(b, " (found by %s)", n.FoundBy)
			}
			b.WriteByte('\n')
		}
	}
	b.WriteString("\n")
}
