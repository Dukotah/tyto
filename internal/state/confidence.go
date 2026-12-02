package state

// Fact confidence (item C6)
// -------------------------
// C1 put PROVENANCE on every node: who found it, with what, when, and whether
// the program derived it as an ancestor rather than seeing it. C6 is the second
// half — what that provenance is WORTH.
//
// Three grades, and the ordering is the whole point:
//
//	observed      a named action saw this directly
//	inferred      it follows from something observed, but nothing saw it
//	unattributed  nothing records who found it at all
//
// Confidence DEGRADES for inferred: a root_domain the program invented because
// an endpoint implied it is a real fact about the engagement, but it is not the
// same kind of fact as a service that answered a probe, and a report that
// presents the two identically is overstating what was done. An unattributed
// fact is weaker still — not because it is wrong, but because nothing can be
// asked about where it came from.
//
// Confidence is DERIVED, never stored: it is a function of provenance (and, for
// a finding, of whether a tool directly observed the condition). Storing it
// would create a second truth that could disagree with the provenance it came
// from, and the first time they disagreed the stored copy would win for no
// reason. The store persists provenance; everything downstream derives this.
//
// This is deliberately NOT a gate. Nothing here denies, withholds or blocks:
// the report can FILTER to observed-only when a reader asks for it, and the
// benchmark reads these grades instead of guessing. An inferred fact stays in
// the report, labelled.

// Confidence grades how strongly a fact is supported by what was actually done.
type Confidence string

const (
	// ConfObserved: a named action observed the fact directly.
	ConfObserved Confidence = "observed"
	// ConfInferred: implied by an observation rather than seen (a derived
	// ancestor node, or a finding a tool suspects but did not confirm).
	ConfInferred Confidence = "inferred"
	// ConfUnattributed: no origin action is recorded, so the fact cannot be
	// traced to anything that ran.
	ConfUnattributed Confidence = "unattributed"
)

// Score is a 0-100 weight for the grade, for consumers that need to sort or
// threshold rather than switch. The gaps are wide on purpose: an inferred fact
// is not "almost observed".
func (c Confidence) Score() int {
	switch c {
	case ConfObserved:
		return 100
	case ConfInferred:
		return 50
	default:
		return 20
	}
}

// Observed reports whether the grade is a direct observation. It is the single
// predicate the report's observed-only filter and the benchmark both use, so
// "what counts as observed" is defined in exactly one place.
func (c Confidence) Observed() bool { return c == ConfObserved }

// Confidence grades the provenance of a graph node or edge.
func (p Provenance) Confidence() Confidence {
	switch {
	case !p.Attributed():
		return ConfUnattributed
	case p.Derived:
		return ConfInferred
	default:
		return ConfObserved
	}
}

// Confidence grades a finding.
//
// A finding adds one thing provenance cannot express: Validated, which in tyto
// means a tool DIRECTLY OBSERVED the condition. An unvalidated finding is a
// candidate — a suspicion the engine could not confirm — so it is inferred
// however well attributed it is. That is the conservative direction: it can
// never promote a candidate to observed.
func (f Finding) Confidence() Confidence {
	if !f.Prov.Attributed() {
		return ConfUnattributed
	}
	if f.Prov.Derived || !f.Validated {
		return ConfInferred
	}
	return ConfObserved
}

// ObservedFindings returns only the findings graded observed — the "filter to
// observed-only" primitive, defined next to the rule it applies.
func (s *State) ObservedFindings() []Finding {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []Finding
	for _, f := range s.findings {
		if f.Confidence().Observed() {
			out = append(out, f)
		}
	}
	return out
}

// ConfidenceCounts tallies the findings per confidence grade.
func (s *State) ConfidenceCounts() map[Confidence]int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := map[Confidence]int{}
	for _, f := range s.findings {
		out[f.Confidence()]++
	}
	return out
}
