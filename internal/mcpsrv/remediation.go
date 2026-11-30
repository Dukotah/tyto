package mcpsrv

// A5 — deny → actionable remediation.
//
// The guard already answers "no" with a typed code and a human sentence. What the
// driving model lacked was a machine-readable answer to "so what do I do now?",
// which is why a denied call used to be followed by a blind retry. Each of the 9
// guard.DenyCode values now carries a Remediation: which field to change, what to
// change it to, which tools are allowed instead, whether the driver can fix it
// itself or whether only the operator can, and — the correction that stops the
// most common wasted turn — whether approve:true would clear it.
//
// THIS CHANGES NO VERDICT. Remediation is derived read-only from the same
// engagement and registry the guard enforces, after the guard has already decided,
// and is attached to the existing denial reply. The same actions are denied; the
// driver is merely told what to do about it. approve:true clears a
// RequireApproval verdict and has never cleared a deny — ApproveClears is false
// for all 9 codes, and a test asserts the denial stands with approve:true set.

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/guard"
)

// AllDenyCodes is every guard.DenyCode, so the remediation table can be proven
// total rather than assumed to be.
var AllDenyCodes = []guard.DenyCode{
	guard.DenyUnspecified,
	guard.DenyUnknownTool,
	guard.DenyOutOfScope,
	guard.DenyInvalidRoE,
	guard.DenyRiskCeiling,
	guard.DenyCategoryForbidden,
	guard.DenyCategoryNotAllowed,
	guard.DenyAuthorization,
	guard.DenyTimeWindow,
	// DenyHardDenied arrived with D5 after A5's table was first written. It is
	// listed here (and covered below) so the table stays provably total rather
	// than degrading this code to the generic default arm, whose advice — "call
	// tyto_scope and pick an in-scope target" — is actively wrong for a floor
	// that no target, risk level or approval can clear.
	guard.DenyHardDenied,
}

// Remediation is the machine-readable "what to do about it" for one denial.
type Remediation struct {
	// DenyCode / Reason mirror the guard's own verdict, unaltered.
	DenyCode string `json:"deny_code"`
	Reason   string `json:"reason"`
	// Change names the single input to change, in the driver's own terms:
	// "target", "tool", "wait", or an "engagement.*" path when only the operator
	// can act. Empty when nothing the driver controls can fix it.
	Change string `json:"change"`
	// Fix is the one-line instruction. Human-readable, but stable and imperative
	// so it can be followed without interpretation.
	Fix string `json:"fix"`
	// ApproveClears is whether re-calling with approve:true would clear this.
	// It is FALSE for every deny code: approve:true relays human sign-off for a
	// RequireApproval verdict and has never overridden a deny. This field exists
	// precisely so the driver stops guessing otherwise.
	ApproveClears bool `json:"approve_clears"`
	// DriverRetryable is whether the driver can fix this itself and re-call.
	DriverRetryable bool `json:"driver_retryable"`
	// OperatorActionRequired is whether clearing it needs a human to change the
	// engagement (and, for scope/risk/authorization, re-authorization).
	OperatorActionRequired bool `json:"operator_action_required"`

	// The substitutions, all derived from the live engagement + registry.
	AllowedTargets      []string `json:"allowed_targets,omitempty"`
	AllowedTools        []string `json:"allowed_tools,omitempty"`
	AllowedCategories   []string `json:"allowed_categories,omitempty"`
	ForbiddenCategories []string `json:"forbidden_categories,omitempty"`
	RiskCeiling         string   `json:"risk_ceiling,omitempty"`
	AttemptedRisk       string   `json:"attempted_risk,omitempty"`
	TimeWindowsUTC      []string `json:"time_windows_utc,omitempty"`
}

// remediationFor builds the remediation for a denial. Total over AllDenyCodes:
// the default arm covers DenyUnspecified and any code added later, so a new code
// degrades to "stop and ask the operator" rather than to silence.
func (s *Server) remediationFor(a action.Action, dec guard.Decision) Remediation {
	r := Remediation{
		DenyCode:      dec.Code.String(),
		Reason:        dec.Reason,
		ApproveClears: false, // invariant: a deny is final; see the package comment
	}
	ceil := s.ceiling()

	switch dec.Code {
	case guard.DenyOutOfScope:
		r.Change = "target"
		r.DriverRetryable = true
		r.AllowedTargets = s.inScopeTargets()
		r.Fix = "Re-call with `target` set to one of allowed_targets, or a host or path under one of them. " +
			"Widening the scope needs the operator and fresh written authorization."
		r.OperatorActionRequired = len(r.AllowedTargets) == 0

	case guard.DenyUnknownTool:
		r.Change = "tool"
		r.DriverRetryable = true
		r.AllowedTools = s.nearToolNames(a.Tool)
		r.Fix = "This tool is not registered, so it fails closed. Re-call with a name from allowed_tools, " +
			"or call tyto_list_tools for the exact names. For anything the arsenal does not cover, use tyto_kali."

	case guard.DenyRiskCeiling:
		r.Change = "tool"
		r.RiskCeiling = s.eng.RoE.MaxRisk
		r.AttemptedRisk = a.Risk.String()
		r.AllowedTools = s.saferAlternatives(a.Tool, ceil)
		r.DriverRetryable = len(r.AllowedTools) > 0
		if r.DriverRetryable {
			r.Fix = fmt.Sprintf("This action's risk (%s) is over the engagement ceiling (%s). Re-call with one of allowed_tools, "+
				"which do the same job within the ceiling.", r.AttemptedRisk, r.RiskCeiling)
		} else {
			r.Change = "engagement.roe.max_risk"
			r.OperatorActionRequired = true
			r.Fix = fmt.Sprintf("This action's risk (%s) is over the engagement ceiling (%s) and no tool of this kind fits under it. "+
				"Only the operator can raise max_risk, which is a re-authorization — do not retry.", r.AttemptedRisk, r.RiskCeiling)
		}

	case guard.DenyCategoryForbidden:
		r.Change = "tool"
		r.ForbiddenCategories = s.eng.RoE.ForbiddenCategories
		r.AllowedCategories = s.eng.RoE.AllowedCategories
		r.AllowedTools = s.toolsInAllowedCategories(ceil)
		r.DriverRetryable = len(r.AllowedTools) > 0
		r.OperatorActionRequired = true
		r.Fix = "This category is on the engagement's forbidden list — a hard rule, not a threshold, so no retry of any shape " +
			"in this category will pass. Pick a tool from allowed_tools instead. Lifting it needs a re-scoped, re-authorized engagement."

	case guard.DenyCategoryNotAllowed:
		r.Change = "tool"
		r.AllowedCategories = s.eng.RoE.AllowedCategories
		r.ForbiddenCategories = s.eng.RoE.ForbiddenCategories
		r.AllowedTools = s.toolsInAllowedCategories(ceil)
		r.DriverRetryable = len(r.AllowedTools) > 0
		r.Fix = "This engagement allows only the categories in allowed_categories. Re-call with one of allowed_tools. " +
			"Adding a category needs the operator to amend the rules of engagement."
		r.OperatorActionRequired = len(r.AllowedTools) == 0

	case guard.DenyAuthorization:
		r.Change = "engagement.authorization"
		r.AttemptedRisk = a.Risk.String()
		r.RiskCeiling = s.eng.RoE.MaxRisk
		r.AllowedTools = s.saferAlternatives(a.Tool, ceil)
		r.OperatorActionRequired = true
		r.DriverRetryable = len(r.AllowedTools) > 0
		r.Fix = "This action tier needs a verified client authorization grant covering this target at this tier. " +
			"Run a lower-risk action from allowed_tools in the same category, or stop: only the operator can load an " +
			"engagement whose signed authorization covers it. approve:true does not substitute for a grant."

	case guard.DenyTimeWindow:
		r.Change = "wait"
		r.TimeWindowsUTC = s.timeWindows()
		r.DriverRetryable = false
		r.Fix = "The engagement restricts operating hours and now is outside them. Do not retry this action now; " +
			"resume inside one of time_windows_utc. Read-only planning (tyto_scope, tyto_findings, tyto_result, tyto_report) still works."

	case guard.DenyInvalidRoE:
		r.Change = "engagement.roe.max_risk"
		r.OperatorActionRequired = true
		r.DriverRetryable = false
		r.Fix = "The engagement file's rules of engagement do not parse (max_risk is invalid), so the guard fails closed for " +
			"every action — this is a configuration fault, not a scope decision. Stop and tell the operator to fix the engagement YAML. " +
			"No retry of any tool or target will pass."

	case guard.DenyHardDenied:
		// The one denial where there is nothing for the driver to change. Say so
		// plainly: the whole point of the hard-deny floor (D5) is that it is not
		// negotiable by target, risk, category or approval, and a remediation
		// that implied otherwise would invite exactly the wasted retry loop A5
		// exists to stop.
		r.Change = ""
		r.DriverRetryable = false
		r.OperatorActionRequired = true
		r.Fix = "This action shape is on the engagement's hard-deny list. It is a floor, not a scope decision: no target, " +
			"no lower risk level, no category and no approve=true will clear it, and re-calling this tool will deny again. " +
			"Do not retry. Pick a different objective, or tell the operator that the engagement's hard_deny list forbids this " +
			"and only they can change the engagement file."

	default: // DenyUnspecified, and any code added after this table was written.
		r.Change = ""
		r.DriverRetryable = false
		r.OperatorActionRequired = true
		r.AllowedTargets = s.inScopeTargets()
		r.RiskCeiling = s.eng.RoE.MaxRisk
		r.Fix = "The guard denied this without a specific category. Treat the boundary as authoritative: call tyto_scope, " +
			"re-check the target and tool against it, and if it still looks in bounds, stop and report it to the operator. Do not retry blind."
	}
	return r
}

// JSON renders the remediation for the reply. It never fails: on a marshal error
// the driver still gets a valid object telling it to stop rather than retry.
func (r Remediation) JSON() string {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return fmt.Sprintf(`{"deny_code":%q,"approve_clears":false,"driver_retryable":false,`+
			`"fix":"remediation could not be rendered; do not retry — call tyto_scope and report to the operator"}`, r.DenyCode)
	}
	return string(b)
}

// inScopeTargets is the machine-readable form of inScopeList.
func (s *Server) inScopeTargets() []string {
	out := make([]string, 0, len(s.eng.Scope.InScope))
	for _, t := range s.eng.Scope.InScope {
		out = append(out, t.Value)
	}
	return out
}

// timeWindows renders the permitted operating windows as "HH:MM-HH:MM" strings.
func (s *Server) timeWindows() []string {
	out := make([]string, 0, len(s.eng.RoE.TimeWindows))
	for _, w := range s.eng.RoE.TimeWindows {
		out = append(out, w.Start+"-"+w.End)
	}
	return out
}

// nearToolNames is didYouMean's candidate list, without the prose.
func (s *Server) nearToolNames(name string) []string {
	q := strings.ToLower(strings.TrimSpace(name))
	if q == "" {
		return nil
	}
	var hits []string
	for _, n := range s.reg.Names() {
		ln := strings.ToLower(n)
		if strings.Contains(ln, q) || strings.Contains(q, ln) || commonPrefixLen(q, ln) >= 4 {
			hits = append(hits, n)
		}
	}
	sort.Strings(hits)
	return hits
}
