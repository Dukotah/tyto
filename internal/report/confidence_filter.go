package report

import (
	"fmt"
	"strings"

	"github.com/dukotah/tyto/internal/state"
)

// Observed-only reporting (item C6)
// ---------------------------------
// Every finding in a built report carries the confidence grade DERIVED from its
// provenance (see internal/state/confidence.go). FilterObserved is the "report
// can filter to observed-only" half: a reader who wants nothing but facts a
// tool directly saw asks for it, and gets a report whose totals describe what
// it actually contains.
//
// It is opt-in, and it is not a quality gate. The default report still carries
// inferred and unattributed findings, labelled — withholding them by default
// would hide real work and, as the wave-12 quality-gate lesson showed, silently
// drop whole classes from the deliverable.

// FilterObserved returns the report with only the observed-confidence findings,
// recounting every total so the header cannot promise findings the document
// does not contain.
//
// The findings it removes are moved to Withheld with a reason, not dropped: an
// operator reading their own copy is entitled to see what the filter took out.
func FilterObserved(r Report) Report {
	kept := make([]FindingView, 0, len(r.Findings))
	withheld := r.Withheld
	for _, f := range r.Findings {
		if f.Confidence == "" || f.Confidence == string(state.ConfObserved) {
			kept = append(kept, f)
			continue
		}
		if f.ProofNote == "" {
			f.ProofNote = fmt.Sprintf("withheld by --observed-only: confidence %s", f.Confidence)
		}
		withheld = append(withheld, f)
	}
	r.Findings = kept
	r.Withheld = withheld
	r.ObservedOnly = true
	recountTotals(&r)
	return r
}

// recountTotals rebuilds the per-report counts over r.Findings. Any filter that
// changes the finding set calls this, so a total can never describe a set the
// report no longer holds.
func recountTotals(r *Report) {
	t := &r.Totals
	t.Findings = len(r.Findings)
	t.Validated, t.Proven, t.Unproven = 0, 0, 0
	t.Observed, t.Inferred, t.Unattributed = 0, 0, 0
	t.BySeverity = map[string]int{}
	for _, f := range r.Findings {
		t.BySeverity[f.Severity]++
		if f.Validated {
			t.Validated++
			if f.Unproven {
				t.Unproven++
			} else if len(f.EvidenceRecords) > 0 {
				t.Proven++
			}
		}
		switch f.Confidence {
		case string(state.ConfInferred):
			t.Inferred++
		case string(state.ConfUnattributed):
			t.Unattributed++
		default:
			t.Observed++
		}
	}
	t.Withheld = len(r.Withheld)
	t.ReportReady = len(r.Findings)
	t.Artifacts, t.ArtifactBytes = artifactTotals(r.Findings)
}

// writeConfidence renders the confidence split into the report summary. It
// prints nothing when no finding carries a grade, so an older report is
// unchanged.
func writeConfidence(b *strings.Builder, r Report) {
	t := r.Totals
	if t.Observed+t.Inferred+t.Unattributed == 0 {
		return
	}
	fmt.Fprintf(b, "- Confidence (from each fact's recorded origin): %d observed, %d inferred, %d unattributed\n",
		t.Observed, t.Inferred, t.Unattributed)
	if r.ObservedOnly {
		b.WriteString("- **This report is filtered to observed-only**: inferred and unattributed findings are listed at the end, not above.\n")
	}
}
