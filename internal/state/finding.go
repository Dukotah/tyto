package state

import "time"

// Severity ranks the impact of a finding.
type Severity int

const (
	SeverityInfo Severity = iota
	SeverityLow
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

func (s Severity) String() string {
	switch s {
	case SeverityInfo:
		return "info"
	case SeverityLow:
		return "low"
	case SeverityMedium:
		return "medium"
	case SeverityHigh:
		return "high"
	case SeverityCritical:
		return "critical"
	default:
		return "unknown"
	}
}

// Finding is something worth reporting that a tool discovered.
//
// The planner tags classify each exported string field for the quarantine
// boundary (see quarantine.go): "safe" fields may enter the planner prompt
// (sanitized); "quarantined" free-text fields are tool-controlled and must
// never reach the model. Operator-facing report rendering sees every field.
type Finding struct {
	ID          string   `planner:"quarantined"`
	Title       string   `planner:"safe"`
	Severity    Severity // enum, rendered safely
	Target      string   `planner:"safe"`
	Description string   `planner:"quarantined"`
	Evidence    string   `planner:"quarantined"` // raw tool output — never into the prompt
	Tool        string   `planner:"quarantined"`
	// Repro is the operator-reproducible steps (a request, a command line) that
	// trigger the condition — the "how to confirm" half of a submittable finding.
	// Impact is the "so what": the consequence to the client if exploited. Both
	// are optional, tool/operator-controlled free text, so they are quarantined
	// from the planner prompt and rendered only operator-facing.
	Repro  string `planner:"quarantined"`
	Impact string `planner:"quarantined"`
	// CVSS is an optional CVSS v3.1 vector string (e.g. "CVSS:3.1/AV:N/...");
	// the report derives a base score from it. Report-facing, not planner-facing.
	CVSS string `planner:"quarantined"`
	// Validated is true when a tool DIRECTLY observed the condition (vs an
	// inference). The report separates validated findings from candidates —
	// tyto's "confirm before you report" discipline. It is ENFORCED, not
	// declared: a finding entering the state with no captured exchange or
	// hashed artefact bound to it is downgraded to advisory and carries a
	// ProofGap saying so (see proofcontract.go).
	Validated bool
	// ProofGap records why a finding that claimed direct observation is carried
	// as advisory instead. Empty for every finding that either never claimed
	// validation or has proof bound to it. It is quarantined from the planner
	// prompt like every other free-text field, and it is the memory that lets
	// the claim be restored when the proof is bound later.
	ProofGap string `planner:"quarantined"`
	FoundAt  time.Time
	// Param names the input the finding is about (a query/form parameter, a
	// header, a cookie) when the producing check knows it. It is part of the
	// finding's identity (item C5): two injectable parameters on one endpoint
	// are two findings, and the pre-C5 (target, title) key could not say so.
	Param string `planner:"quarantined"`
	// Fingerprint is the finding's stable cross-run identity (see
	// fingerprint.go). AddFinding computes it when it is empty, so a caller
	// never has to — and, like the graph's dedup key, is never trusted to.
	Fingerprint string `planner:"quarantined"`
	// LastSeen is the most recent time this finding was observed, and
	// Occurrences how many observations have folded into it. A re-run UPDATES
	// these instead of appending a duplicate, which is what makes "the same
	// issue, still there" distinguishable from "a second issue".
	LastSeen    time.Time
	Occurrences int
	// Prov names the action that produced this finding, the tool it ran, the
	// target it was pointed at, and when (item C6). AddFinding fills it from
	// the engagement's current discovery context, falling back to the finding's
	// own tool, so every finding can say where it came from; an unattributable
	// finding carries ProvUnattributed rather than an empty string pretending
	// to be an attribution. Confidence() is derived from this — see
	// confidence.go — and is never stored.
	Prov Provenance
}

// Age reports how long the finding has been observed (first to most recent
// sighting). It is zero for a finding seen exactly once.
func (f Finding) Age() time.Duration {
	if f.LastSeen.IsZero() || f.FoundAt.IsZero() {
		return 0
	}
	return f.LastSeen.Sub(f.FoundAt)
}
