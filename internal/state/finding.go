package state

import (
	"strings"
	"time"
)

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
	// tyto's "confirm before you report" discipline.
	Validated bool
	FoundAt   time.Time
}

// Key is the finding's identity for deduplication and for binding evidence:
// one logical issue is one (target, title) pair. Finding.ID is NOT unique — tools
// derive it from the action id, which repeats every planning cycle.
func (f Finding) Key() string {
	return strings.ToLower(f.Target) + "\x00" + strings.ToLower(f.Title)
}
