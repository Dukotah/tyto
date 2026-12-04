package run

import (
	"fmt"
	"net"
	"sort"
	"strings"

	"github.com/dukotah/tyto/internal/engagement"
	"github.com/dukotah/tyto/internal/evidence"
	"github.com/dukotah/tyto/internal/report"
	"github.com/dukotah/tyto/internal/state"
)

// Wrap-up (item B8)
// ----------------
// A run used to produce a deliverable only if it finished tidily. The report was
// rendered at the very end of the CLI's happy path, after the engine returned
// nil — so Ctrl-C ten minutes into a forty-minute engagement returned a context
// error and nothing else. Hours of real findings existed in memory and were
// thrown away, and the operator's only recourse was to run it all again.
//
// WrapUp is the pass that runs on EVERY termination, including an interrupted
// one. It dedups findings, fills in evidence that exists but was never bound,
// scores every finding against H2's quality scorer, and renders the report with
// a partial banner when the run did not finish. It changes nothing about what is
// allowed or denied.
//
// It now also runs the gate, when the caller asks for it (WrapUpInput.Gate).
// H2's gate used to bypass this pass entirely, which had the ordering exactly
// backwards: it withheld findings for having no evidence, and the step that
// would have bound their evidence ran only on the ungated path. The gate is
// therefore applied HERE, after the fill and after the evidence contract has
// re-judged each claim, so a withheld finding is one that genuinely has nothing
// behind it. The withheld findings are retained in the report's withheld
// section, never dropped.

// FillEvidence binds captured-but-unassociated exchanges to the findings they
// belong to and then re-runs the evidence contract over the result, returning
// how many exchanges were bound and how many claims were restored or withdrawn.
//
// It is the half of the wrap-up pass the non-markdown formats need. They render
// outside WrapUp, and with the quality gate on by default a report built before
// the fill would withhold findings for lacking evidence that this run captured
// and merely failed to bind — judging the binding, not the finding.
func FillEvidence(st *state.State, store evidence.Store) (filled, restored, withdrawn int) {
	if st == nil {
		return 0, 0, 0
	}
	filled = fillMissingEvidence(st, store)
	restored, withdrawn = st.ReapplyProofContract()
	return filled, restored, withdrawn
}

// maxFilledPerFinding caps how many unbound exchanges are attributed to one
// finding. Attribution by (tool, host) is circumstantial, not proof, so it is
// kept small and clearly labelled rather than hoovering the whole archive in.
const maxFilledPerFinding = 3

// WrapUpInput is everything the wrap-up pass needs. Only State is required.
type WrapUpInput struct {
	Engagement *engagement.Engagement
	State      *state.State
	// Evidence is the run's archive. When it implements evidence.Archive, the
	// pass can also FILL evidence: bind exchanges that the run captured but
	// never associated with the finding they belong to.
	Evidence evidence.Store
	// Session carries the ending, the ledger and the goal tree for the footer.
	Session *Session
	// Threshold is the quality bar findings are scored against (0 = H2's
	// default).
	Threshold int
	// Gate withholds the sub-threshold findings instead of merely labelling
	// them. It is the --quality-gate flag, threaded through the wrap-up pass
	// rather than around it, so a gated report still gets the dedup, the
	// evidence fill and the partial banner. Without that ordering the gate
	// withheld findings whose proof the very next step would have bound.
	Gate bool
}

// WrapUpResult is the deliverable plus what the pass did to produce it.
type WrapUpResult struct {
	Report   report.Report
	Markdown string
	// Deduped is how many duplicate findings were merged away.
	Deduped int
	// EvidenceFilled is how many exchanges were newly bound to a finding that
	// had none.
	EvidenceFilled int
	// Partial is whether the report carries the partial banner.
	Partial bool
	// Scored is how many findings carry a quality score.
	Scored int
	// ProofRestored / ProofWithdrawn are the evidence contract's verdict after
	// the fill: claims whose proof turned up, and claims that still have none.
	ProofRestored  int
	ProofWithdrawn int
	// Withheld is how many findings the gate held out of the client report. It
	// is zero when Gate is off, which is not the same fact as "nothing was
	// sub-threshold" — scoring still says that.
	Withheld int
}

// WrapUp runs the mandatory termination pass and returns the finished report. It
// never returns an error for a run that went badly — a bad run still deserves a
// deliverable — only for an input it cannot work with at all.
func WrapUp(in WrapUpInput) (WrapUpResult, error) {
	var res WrapUpResult
	if in.State == nil {
		return res, fmt.Errorf("wrap-up: no run state")
	}
	eng := in.Engagement
	if eng == nil {
		eng = &engagement.Engagement{ID: "unknown", Client: "unknown"}
	}

	// 1. Fill missing evidence FIRST, so the report is built over the completed
	//    associations rather than having to be rebuilt afterwards.
	res.EvidenceFilled = fillMissingEvidence(in.State, in.Evidence)
	// 1b. Re-run the evidence contract now that the fill is done: a finding that
	//     entered as advisory because its proof was not yet bound has its claim
	//     restored, and a claim that still has nothing behind it is withdrawn.
	//     The contract is inert when no oracle is installed.
	res.ProofRestored, res.ProofWithdrawn = in.State.ReapplyProofContract()

	// 2. Build, then dedup. Dedup runs on the built views so a merged finding
	//    keeps the union of both copies' evidence.
	r := report.BuildWithEvidence(eng, in.State, in.Evidence)
	r, res.Deduped = dedupFindings(r)

	// 3. Score every finding (H2), and withhold the sub-threshold ones when the
	//    gate is on. Off, ScoreReport attaches scores WITHOUT gating: the
	//    operator sees the bar, the client is not quietly handed less.
	if in.Gate {
		r = report.BuildClient(r, report.ClientOptions{Threshold: in.Threshold, Enrich: true})
		res.Withheld = len(r.Withheld)
	} else {
		r = report.ScoreReport(r, report.ClientOptions{Threshold: in.Threshold, Enrich: true})
	}
	for _, f := range r.Findings {
		if f.Quality != nil {
			res.Scored++
		}
	}
	res.Report = r

	// 4. Render, with the banner when the run did not finish.
	var sb strings.Builder
	res.Partial = in.Session.Partial()
	if res.Partial {
		sb.WriteString(PartialBanner + "\n\n")
	}
	sb.WriteString(report.RenderReport(r))
	if in.Session != nil {
		sb.WriteString("\n")
		sb.WriteString(RenderSummary(in.Session))
	}
	if res.Deduped > 0 || res.EvidenceFilled > 0 {
		sb.WriteString(fmt.Sprintf("\n_Wrap-up: %d duplicate finding(s) merged; %d captured exchange(s) attributed to findings that cited none (attribution is by issuing tool and host — circumstantial, and it does not make a finding validated)._\n",
			res.Deduped, res.EvidenceFilled))
	}
	res.Markdown = sb.String()
	return res, nil
}

// ── dedup ───────────────────────────────────────────────────────────────────

// dedupFindings merges findings that are the same issue reported twice. State
// already dedups on an exact (target, title) match, so what survives to here are
// the near-misses: the same check reported with different spacing, casing or
// trailing punctuation by two code paths. Merging is CONSERVATIVE — same target,
// same tool, same normalized title — because collapsing two genuinely different
// issues into one would understate a client's exposure, which is the worse error.
func dedupFindings(r report.Report) (report.Report, int) {
	type slot struct{ idx int }
	seen := map[string]slot{}
	out := make([]report.FindingView, 0, len(r.Findings))
	merged := 0
	for _, f := range r.Findings {
		key := strings.ToLower(f.Target) + "\x00" + strings.ToLower(f.Tool) + "\x00" + normalizeTitle(f.Title)
		if s, ok := seen[key]; ok {
			out[s.idx] = mergeFindings(out[s.idx], f)
			merged++
			continue
		}
		seen[key] = slot{idx: len(out)}
		out = append(out, f)
	}
	if merged == 0 {
		return r, 0
	}
	r.Findings = out
	r.Totals.Findings = len(out)
	// Recount severities and validation over what actually remains, or the
	// header would describe a finding set the document no longer contains.
	r.Totals.BySeverity = map[string]int{}
	r.Totals.Validated, r.Totals.Proven, r.Totals.Unproven = 0, 0, 0
	for _, f := range out {
		r.Totals.BySeverity[strings.ToLower(f.Severity)]++
		if !f.Validated {
			continue
		}
		r.Totals.Validated++
		if f.Unproven {
			r.Totals.Unproven++
		} else if len(f.EvidenceRecords) > 0 {
			r.Totals.Proven++
		}
	}
	return r, merged
}

// normalizeTitle folds the spelling differences that make one issue look like
// two: case, punctuation and runs of whitespace.
func normalizeTitle(s string) string {
	var b strings.Builder
	lastSpace := false
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
			lastSpace = false
		default:
			if !lastSpace && b.Len() > 0 {
				b.WriteByte(' ')
				lastSpace = true
			}
		}
	}
	return strings.TrimSpace(b.String())
}

// mergeFindings folds b into a, keeping the stronger claim on every axis: the
// higher severity, validation if either copy was validated, the union of the
// evidence, and any field the other copy filled in.
func mergeFindings(a, b report.FindingView) report.FindingView {
	if severityRank(b.Severity) > severityRank(a.Severity) {
		a.Severity = b.Severity
	}
	a.Validated = a.Validated || b.Validated
	// Unproven is a claim about THIS finding's proof; after a merge it is only
	// true if neither copy had an exchange.
	a.Unproven = a.Unproven && b.Unproven
	if a.CVSS == 0 && b.CVSS != 0 {
		a.CVSS, a.CVSSVector = b.CVSS, b.CVSSVector
	}
	for _, field := range []struct {
		dst *string
		src string
	}{
		{&a.Description, b.Description},
		{&a.Repro, b.Repro},
		{&a.Impact, b.Impact},
		{&a.Evidence, b.Evidence},
		{&a.Remediation, b.Remediation},
		{&a.ProofNote, b.ProofNote},
	} {
		if strings.TrimSpace(*field.dst) == "" {
			*field.dst = field.src
		}
	}
	have := map[string]bool{}
	for _, rec := range a.EvidenceRecords {
		have[rec.EvidenceID] = true
	}
	for _, rec := range b.EvidenceRecords {
		if !have[rec.EvidenceID] {
			a.EvidenceRecords = append(a.EvidenceRecords, rec)
			have[rec.EvidenceID] = true
		}
	}
	return a
}

// severityRank orders severity strings so a merge can keep the higher one.
func severityRank(s string) int {
	switch strings.ToLower(s) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

// ── evidence fill ───────────────────────────────────────────────────────────

// fillMissingEvidence binds exchanges the run already captured to findings that
// cite none. A finding with no proof is usually not a finding with no traffic
// behind it — it is a finding whose producing adapter never called Associate —
// and the exchange is sitting in the archive unreferenced.
//
// Attribution is by issuing tool AND host, and it is capped. It is deliberately
// labelled as circumstantial in the report: it does NOT set Validated, and it
// does not clear the Unproven flag's meaning for a finding that claims direct
// observation. Giving adapters real transcripts upstream is the proper fix; this
// recovers what is already there.
func fillMissingEvidence(st *state.State, store evidence.Store) int {
	archive, ok := store.(evidence.Archive)
	if !ok || archive == nil {
		return 0
	}
	filled := 0
	for _, f := range st.Findings() {
		if len(archive.For(f.ID)) > 0 {
			continue
		}
		tool := strings.TrimSpace(f.Tool)
		host := hostOf(f.Target)
		if tool == "" || host == "" {
			continue
		}
		recs := archive.Query(evidence.Query{Tool: tool, Host: host})
		if len(recs) == 0 {
			continue
		}
		// Prefer the most recent exchanges: they are the ones the finding was
		// most likely drawn from. Seq is the archive's canonical order and
		// breaks ties that a timestamp cannot.
		sort.SliceStable(recs, func(i, j int) bool {
			if recs[i].CapturedAt.Equal(recs[j].CapturedAt) {
				return recs[i].Seq > recs[j].Seq
			}
			return recs[i].CapturedAt.After(recs[j].CapturedAt)
		})
		var ids []string
		for _, rec := range recs {
			if len(ids) >= maxFilledPerFinding {
				break
			}
			ids = append(ids, rec.EvidenceID)
		}
		archive.Associate(f.ID, ids...)
		filled += len(ids)
	}
	return filled
}

// hostOf extracts the bare host[:port] an archive Record is keyed by from a
// finding's target, which may be a URL, a host:port or a bare host.
func hostOf(target string) string {
	t := strings.TrimSpace(target)
	if i := strings.Index(t, "://"); i >= 0 {
		t = t[i+3:]
	}
	if i := strings.IndexAny(t, "/?#"); i >= 0 {
		t = t[:i]
	}
	if _, _, err := net.SplitHostPort(t); err == nil {
		return t // already host:port, which is how the archive keys a record
	}
	return t
}
