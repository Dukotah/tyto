package mcpsrv

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/evidence"
	"github.com/dukotah/tyto/internal/guard"
	"github.com/dukotah/tyto/internal/tool"
)

// execAction is the single-action execution path — the MCP mirror of the
// engine's admit→execute→commit, with the SAME guard, approval, and audit order.
func (s *Server) execAction(ctx context.Context, toolName, target string, params map[string]string, rationale string, approved bool) (string, bool) {
	toolName = strings.TrimSpace(toolName)
	target = strings.TrimSpace(target)
	if toolName == "" || target == "" {
		return "ERROR: both 'tool' and 'target' are required.", true
	}
	if params == nil {
		params = map[string]string{}
	}

	id := fmt.Sprintf("mcp-%03d", s.actionNo.Add(1))

	t, ok := s.reg.Get(toolName)
	if !ok {
		// Unknown tool fails closed, exactly as the guard would (its step 0 emits
		// the same DenyUnknownTool). Routed through denyGuidance so the driver gets
		// the same remediation shape as every other denial (A5), and audited so an
		// unknown-tool attempt leaves a record like any other refused action.
		dec := guard.Decision{
			Verdict: guard.VerdictDeny,
			Code:    guard.DenyUnknownTool,
			Reason:  fmt.Sprintf("unknown tool %q (not registered)", toolName),
		}
		_ = s.audit.Record("decision", map[string]any{
			"action": id, "tool": toolName, "target": target,
			"verdict": dec.Verdict.String(), "allowed": false, "reason": dec.Reason,
			"deny_code": dec.Code.String(), "source": "mcp",
		})
		return s.denyGuidance(action.Action{ID: id, Tool: toolName, Target: target, Params: params}, dec), true
	}

	a := action.Action{
		ID:        id,
		Tool:      toolName,
		Category:  t.Category().String(),
		Target:    target,
		Params:    params,
		Risk:      t.MaxRisk(),
		Rationale: rationale,
	}

	// 1. Scope Guard — authoritative, fail closed.
	dec := s.guard.Evaluate(a)
	_ = s.audit.Record("decision", map[string]any{
		"action": id, "tool": toolName, "target": target,
		"declared_category": a.Category, "declared_risk": a.Risk.String(),
		"verdict": dec.Verdict.String(), "allowed": dec.IsAllowed(), "reason": dec.Reason,
		"deny_code": dec.Code.String(), "source": "mcp",
	})
	if dec.Verdict == guard.VerdictDeny {
		return s.denyGuidance(a, dec), true
	}

	// 2. Approval gate: guard-required OR tool-forced (kali for mutating commands).
	needApproval := dec.Verdict == guard.VerdictRequireApproval
	if ag, ok := t.(tool.ApprovalGater); ok && ag.NeedsApproval(params) {
		needApproval = true
	}
	// Per-engagement always-allow (D5): if a human already signed this exact
	// action shape off in the engagement file, don't prompt again. This removes
	// the PROMPT only — guard.AlwaysAllowed re-runs the entire guard and returns
	// false on any deny (hard-deny included) or above the entry's declared
	// ceiling, and the entry's provenance is written to the audit so the skipped
	// prompt is still attributable.
	if needApproval {
		if entry, ok := s.guard.AlwaysAllowed(a); ok {
			_ = s.audit.Record("approval_always_allowed", map[string]any{
				"action": id, "tool": toolName, "target": target,
				"approver": entry.By, "allowed_at": entry.At.UTC(),
				"reason": entry.Reason, "provenance": entry.Provenance(), "source": "mcp",
			})
			needApproval = false
		}
	}
	if needApproval && !approved {
		_ = s.audit.Record("approval_required", map[string]any{
			"action": id, "tool": toolName, "target": target, "reason": dec.Reason, "source": "mcp",
		})
		reason := dec.Reason
		if reason == "" {
			reason = "this action is state-changing / high-impact and requires human authorization"
		}
		return fmt.Sprintf("BLOCKED — human approval required: %s\n\nConfirm with the operator, then re-call this tool with approve=true to run it.", reason), false
	}
	if needApproval && approved {
		_ = s.audit.Record("approval_granted", map[string]any{
			"action": id, "tool": toolName, "target": target, "approver": "operator-via-agent", "source": "mcp",
		})
	}

	// 3. Execute. Replay any established session cookie for this host.
	_ = s.audit.Record("action", map[string]any{"action": id, "tool": toolName, "target": target, "params": params, "source": "mcp"})
	if c := s.sessions[hostKey(target)]; c != "" {
		a.Cookie = c
	}

	cctx, cancel := context.WithTimeout(ctx, PerCallTimeout)
	defer cancel()
	// Tag the action's context so every HTTP exchange this tool issues is
	// archived and attributed to it, exactly as the engine does on its own
	// admit path (internal/engine). No adapter has to know: the recording
	// transport reads the tag off the context it was already given. Without
	// this an agent-driven report cites nothing, and a claim of "validated"
	// with no exchange behind it would be credited as proven downstream.
	var cap *evidence.Capture
	if s.evidence != nil {
		cctx, cap = evidence.TagContext(cctx, toolName, id)
	}
	res, err := t.Execute(cctx, a)
	if err != nil {
		_ = s.audit.Record("result", map[string]any{"action": id, "success": false, "error": err.Error(), "source": "mcp"})
		return fmt.Sprintf("tool %q errored: %v", toolName, err), true
	}

	// 4. Fold results into shared state (the agent's persistent memory).
	//    Bind this action's captured exchanges to every finding it produced
	//    first, so a finding's proof is the literal traffic behind it. A finding
	//    with no bound exchange is flagged unproven by internal/report, which is
	//    what stops an agent being paid for an assertion it never observed.
	var exchangeIDs []string
	if s.evidence != nil && cap != nil {
		exchangeIDs = cap.IDs()
	}
	var newFindings, newAssets, newCreds int
	for _, f := range res.Findings {
		if len(exchangeIDs) > 0 {
			s.evidence.Associate(f.ID, exchangeIDs...)
		}
		if s.state.AddFinding(f) {
			newFindings++
		}
	}
	for i := range res.Assets {
		asset := res.Assets[i]
		if s.state.AddAsset(&asset) {
			newAssets++
		}
	}
	for _, c := range res.Credentials {
		if s.state.AddCredential(c) {
			newCreds++
			_ = s.audit.Record("credential", c.Redacted())
		}
	}
	if res.Session != nil && res.Session.Cookie != "" {
		s.sessions[hostKey(res.Session.Host)] = res.Session.Cookie
	}
	_ = s.audit.Record("result", map[string]any{
		"action": id, "success": res.Success, "output": res.Output,
		"findings": len(res.Findings), "assets": len(res.Assets), "source": "mcp",
	})

	// 5. Budget the reply. The complete output is already in the audit record
	//    above; keep the full result drillable and hand the driver a summary that
	//    fits its context window (A4).
	s.results.put(storedResult{id: id, tool: toolName, target: target, res: res})
	return s.summarize(id, toolName, target, res, newFindings, newAssets, newCreds), false
}

func dur(res action.Result) string {
	if res.StartedAt.IsZero() || res.FinishedAt.IsZero() {
		return ""
	}
	return res.FinishedAt.Sub(res.StartedAt).Round(time.Millisecond).String()
}
