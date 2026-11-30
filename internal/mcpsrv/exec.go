package mcpsrv

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/dukotah/tyto/internal/action"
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

	t, ok := s.reg.Get(toolName)
	if !ok {
		return fmt.Sprintf("DENIED: unknown tool %q (not registered). %s", toolName, s.didYouMean(toolName)), true
	}

	id := fmt.Sprintf("mcp-%03d", s.actionNo.Add(1))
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
	res, err := t.Execute(cctx, a)
	if err != nil {
		_ = s.audit.Record("result", map[string]any{"action": id, "success": false, "error": err.Error(), "source": "mcp"})
		return fmt.Sprintf("tool %q errored: %v", toolName, err), true
	}

	// 4. Fold results into shared state (the agent's persistent memory).
	var newFindings, newAssets, newCreds int
	for _, f := range res.Findings {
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

	return s.formatResult(toolName, target, res, newFindings, newAssets, newCreds), false
}

func (s *Server) formatResult(toolName, target string, res action.Result, nf, na, nc int) string {
	var b strings.Builder
	status := "OK"
	if !res.Success {
		status = "completed (no success flag)"
	}
	fmt.Fprintf(&b, "[%s] %s %s — %s\n", status, toolName, target, dur(res))
	if res.Err != "" {
		fmt.Fprintf(&b, "note: %s\n", res.Err)
	}
	fmt.Fprintf(&b, "new: %d finding(s), %d asset(s), %d credential(s)\n", nf, na, nc)
	if len(res.Findings) > 0 {
		b.WriteString("\nfindings this run:\n")
		for _, f := range res.Findings {
			mark := ""
			if f.Validated {
				mark = " [validated]"
			}
			fmt.Fprintf(&b, "  - [%s] %s (%s)%s\n", f.Severity.String(), f.Title, f.Target, mark)
		}
	}
	if len(res.Assets) > 0 {
		b.WriteString("\nassets this run:\n")
		for _, as := range res.Assets {
			fmt.Fprintf(&b, "  - %s: %s\n", as.Type, as.Value)
		}
	}
	if strings.TrimSpace(res.Output) != "" {
		b.WriteString("\noutput:\n")
		b.WriteString(res.Output)
		b.WriteByte('\n')
	}
	return b.String()
}

func dur(res action.Result) string {
	if res.StartedAt.IsZero() || res.FinishedAt.IsZero() {
		return ""
	}
	return res.FinishedAt.Sub(res.StartedAt).Round(time.Millisecond).String()
}
