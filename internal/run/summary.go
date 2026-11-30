package run

import (
	"fmt"
	"strings"
	"time"
)

// PartialBanner is the first line of a report for a run that did not finish. It
// is deliberately blunt: a client reading a deliverable must not have to infer
// from a missing section that the testing stopped early.
const PartialBanner = "> **PARTIAL REPORT** — this run did not complete. What follows is everything that was gathered before it stopped; the untested surface below is untested, not clean."

// Partial reports whether this session's report must carry the banner. A run is
// partial when its ending was not a clean finish, and ALSO when it claims to
// have finished while goals remain unmet — "the planner ran out of ideas" is not
// the same as "the objectives were met", and the report must not let the two
// read alike.
func (s *Session) Partial() bool {
	if s == nil {
		return true
	}
	if s.Terminal.Reason == "" {
		return true
	}
	if s.Terminal.Reason.Partial() {
		return true
	}
	return s.Goals.Len() > 0 && !s.Goals.AllMet()
}

// RenderSummary renders the report footer: how the run ended, what it spent, and
// how far it got through each stated objective. One block, so an operator never
// has to reconcile three different places that each know part of the answer.
func RenderSummary(s *Session) string {
	if s == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString("## Run summary\n\n")
	if s.Partial() {
		b.WriteString(PartialBanner + "\n\n")
	}
	fmt.Fprintf(&b, "- Run: `%s`", s.ID)
	if s.Resumes > 0 {
		fmt.Fprintf(&b, " (resumed %d time(s))", s.Resumes)
	}
	b.WriteString("\n")
	fmt.Fprintf(&b, "- Engagement: `%s`", s.EngagementID)
	if s.ScopeHash != "" {
		fmt.Fprintf(&b, " · scope `%s`", short(s.ScopeHash))
	}
	b.WriteString("\n")
	if !s.StartedAt.IsZero() {
		fmt.Fprintf(&b, "- Started: %s\n", s.StartedAt.Format(time.RFC3339))
	}
	if !s.EndedAt.IsZero() {
		fmt.Fprintf(&b, "- Ended: %s\n", s.EndedAt.Format(time.RFC3339))
	}
	ending := "not recorded"
	if s.Terminal.Reason != "" {
		ending = fmt.Sprintf("**%s** — %s", s.Terminal.Reason, s.Terminal.Reason.Headline())
		if s.Terminal.Detail != "" {
			ending += " (" + s.Terminal.Detail + ")"
		}
	}
	fmt.Fprintf(&b, "- Ending: %s\n", ending)

	b.WriteString("\n### Budget ledger\n\n```\n")
	b.WriteString(RenderLedger(s.Usage, s.Budget))
	b.WriteString("```\n")

	b.WriteString("\n### Objectives\n\n")
	b.WriteString(RenderGoals(s.Goals))
	return b.String()
}
