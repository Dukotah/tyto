package engagement

import (
	"fmt"
	"strings"
	"time"

	"github.com/dukotah/tyto/internal/action"
)

// PolicyEntry is one per-engagement policy-list row: a precise description of a
// concrete action shape, plus the PROVENANCE of the decision to list it (who,
// when, why). Provenance is mandatory at load time, so an entry can never be the
// reason an action ran without the audit trail naming the human behind it.
//
// Two lists use this type, with deliberately asymmetric power:
//
//   - rules_of_engagement.always_allow — removes the APPROVAL PROMPT for a
//     routine, provably-safe action. It never removes an enforcement check: an
//     always-allowed action is still scope-checked, risk-ceiling-checked,
//     category-checked, authorization-checked and time-window-checked exactly as
//     before, and a matching entry is honoured only if the guard's verdict is
//     already non-deny. This is less FRICTION, not less enforcement.
//   - rules_of_engagement.hard_deny — an absolute floor. A matching action is
//     denied by the guard itself, which means it is refused before any approval
//     gate is ever consulted, so no `approve: true` from any driver can clear it.
type PolicyEntry struct {
	// Tool is the registered tool name this entry covers. Required and concrete:
	// there is intentionally no wildcard, so a listing decision always names the
	// thing it is about.
	Tool string `yaml:"tool"`
	// Targets narrows the entry to specific hosts/CIDRs/domains/URLs, using the
	// same typed matching as scope entries. Empty means "any target that is
	// already in scope" — scope itself remains the outer boundary.
	Targets []Target `yaml:"targets"`
	// Params requires an exact value for each named parameter.
	Params map[string]string `yaml:"params"`
	// ParamContains requires each named parameter to contain the given substring
	// (e.g. command: "nmap -sV" for a routine kali invocation).
	ParamContains map[string]string `yaml:"param_contains"`
	// MaxRisk caps how intrusive an action this always_allow entry may cover.
	// Defaults to "medium" when unset, so pre-authorising anything high-risk has
	// to be written down explicitly, next to who allowed it and why. Not valid on
	// a hard_deny entry (a denial has no risk ceiling).
	MaxRisk string `yaml:"max_risk"`

	// By names the human who made this listing decision. Required.
	By string `yaml:"by"`
	// At is when the decision was made. Required.
	At time.Time `yaml:"at"`
	// Reason is why. Required.
	Reason string `yaml:"reason"`
}

// DefaultPolicyMaxRisk is the risk ceiling an always_allow entry gets when it
// does not declare one.
const DefaultPolicyMaxRisk = action.RiskMedium

// RiskCeiling returns the entry's declared ceiling, or DefaultPolicyMaxRisk.
func (p PolicyEntry) RiskCeiling() (action.RiskLevel, error) {
	if strings.TrimSpace(p.MaxRisk) == "" {
		return DefaultPolicyMaxRisk, nil
	}
	return action.ParseRiskLevel(p.MaxRisk)
}

// Provenance renders the entry's who/when/why for audit records and operator
// output. It is never empty for a loaded entry, because validate() requires the
// fields it reads.
func (p PolicyEntry) Provenance() string {
	at := p.At.UTC().Format(time.RFC3339)
	return fmt.Sprintf("by %s on %s: %s", p.By, at, p.Reason)
}

// Matches reports whether a concrete action shape falls under this entry. All
// stated conditions must hold (tool, targets, params, param substrings); unstated
// conditions do not widen the entry beyond the caller's own scope check.
func (p PolicyEntry) Matches(toolName, target string, params map[string]string) bool {
	if p.Tool == "" || !strings.EqualFold(p.Tool, toolName) {
		return false
	}
	if len(p.Targets) > 0 && !(Scope{InScope: p.Targets}).Contains(target) {
		return false
	}
	for k, want := range p.Params {
		if params[k] != want {
			return false
		}
	}
	for k, want := range p.ParamContains {
		if !strings.Contains(params[k], want) {
			return false
		}
	}
	return true
}

// validate checks an entry is complete enough to be relied on. kind is the yaml
// field name, used in error messages. allowCeiling is true only for always_allow.
func (p PolicyEntry) validate(kind string, allowCeiling bool) error {
	if strings.TrimSpace(p.Tool) == "" {
		return fmt.Errorf("%s: tool is required (no wildcards — name the tool)", kind)
	}
	for _, t := range p.Targets {
		if err := t.validate(); err != nil {
			return fmt.Errorf("%s[%s].targets: %w", kind, p.Tool, err)
		}
	}
	// Provenance is not optional: an unattributed listing decision is exactly the
	// kind of hole the audit log exists to prevent.
	if strings.TrimSpace(p.By) == "" {
		return fmt.Errorf("%s[%s]: by is required (who made this decision)", kind, p.Tool)
	}
	if p.At.IsZero() {
		return fmt.Errorf("%s[%s]: at is required (when the decision was made)", kind, p.Tool)
	}
	if strings.TrimSpace(p.Reason) == "" {
		return fmt.Errorf("%s[%s]: reason is required (why)", kind, p.Tool)
	}
	if !allowCeiling && strings.TrimSpace(p.MaxRisk) != "" {
		return fmt.Errorf("%s[%s]: max_risk is not valid on a hard_deny entry — a denial has no ceiling", kind, p.Tool)
	}
	if _, err := p.RiskCeiling(); err != nil {
		return fmt.Errorf("%s[%s].max_risk: %w", kind, p.Tool, err)
	}
	return nil
}

// HardDenied returns the first hard_deny entry matching the action shape.
func (r RoE) HardDenied(toolName, target string, params map[string]string) (PolicyEntry, bool) {
	for _, e := range r.HardDeny {
		if e.Matches(toolName, target, params) {
			return e, true
		}
	}
	return PolicyEntry{}, false
}

// AlwaysAllowed returns the first always_allow entry that matches the action
// shape AND whose declared risk ceiling covers the action's AUTHORITATIVE
// effective risk. Callers must have established that the guard does not deny the
// action before acting on the result.
func (r RoE) AlwaysAllowed(toolName, target string, params map[string]string, effRisk action.RiskLevel) (PolicyEntry, bool) {
	for _, e := range r.AlwaysAllow {
		if !e.Matches(toolName, target, params) {
			continue
		}
		ceiling, err := e.RiskCeiling()
		if err != nil || effRisk > ceiling {
			continue
		}
		return e, true
	}
	return PolicyEntry{}, false
}
