package mcpsrv

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/approval"
	"github.com/dukotah/tyto/internal/audit"
	"github.com/dukotah/tyto/internal/evidence"
	"github.com/dukotah/tyto/internal/guard"
	"github.com/dukotah/tyto/internal/tool"
)

// execAction is the single-action execution path — the MCP mirror of the
// engine's admit→execute→commit, with the SAME guard, approval, and audit order.
func (s *Server) execAction(ctx context.Context, toolName, target string, params map[string]string, rationale string, approved bool) (string, bool) {
	text, isErr, _, _ := s.execActionResult(ctx, toolName, target, params, rationale, approved)
	return text, isErr
}

// execActionResult is execAction with the adapter's own result handed back as
// well as the driver-facing text. The chain driver (chain.go) needs the typed
// result — a stage's proof regexp and its carry rules read Result.Output, and a
// stage that cannot see the output cannot prove the capability it claims.
//
// It exists so there is exactly ONE place where an action meets an adapter. The
// alternative was a second dispatch for chains, which would have had to repeat
// the guard call, the approval gate, the audit writes, the evidence tagging and
// the state fold — and would therefore have been the obvious place for one of
// them to go missing. The result is nil whenever nothing ran: an unknown tool, a
// denial, a blocked approval, or an adapter error. A nil result with no error is
// the signal that the action was REFUSED, not that it returned nothing.
// execActionResult returns the driver-facing text, whether it is an error, the
// raw result, and THE IDS OF THE EXCHANGES THIS ACTION ARCHIVED.
//
// The exchange ids are returned because a caller can own a finding this function
// never sees. The chain driver is the case that forced it: a stage's capability
// finding is minted after the chain finishes, from the ledger, so the exchanges
// the stage actually captured were bound to the ADAPTER's findings and the
// capability finding — the one the answer keys match on — cited nothing. It read
// "validated but cites no exchange", and the benchmark's proof gate correctly
// refused to pay for the priv-esc tier the run had demonstrably crossed.
func (s *Server) execActionResult(ctx context.Context, toolName, target string, params map[string]string, rationale string, approved bool) (string, bool, *action.Result, []string) {
	toolName = strings.TrimSpace(toolName)
	target = strings.TrimSpace(target)
	if toolName == "" || target == "" {
		return "ERROR: both 'tool' and 'target' are required.", true, nil, nil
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
		return s.denyGuidance(action.Action{ID: id, Tool: toolName, Target: target, Params: params}, dec), true, nil, nil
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
		return s.denyGuidance(a, dec), true, nil, nil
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
	// 2b. The durable approval queue (D1/A6). A gate is no longer an in-flight
	// bool: it becomes a persisted request carrying its justification and blast
	// radius, and the owner's answer survives this process. This does not change
	// WHICH actions are gated — the guard decided that above, and nothing here
	// can clear a Deny — it only means the answer is recorded once and found
	// again, including by a driver that reconnected after being killed mid-gate.
	var approvalID string
	if needApproval {
		reason := dec.Reason
		if reason == "" {
			reason = "this action is state-changing / high-impact and requires human authorization"
		}
		req, _, qerr := s.approvals.Ask(approval.Request{
			Engagement:  s.eng.ID,
			ActionID:    id,
			Tool:        toolName,
			Target:      target,
			Params:      params,
			Category:    t.Category().String(),
			Risk:        t.MaxRisk().String(),
			Rationale:   rationale,
			GuardReason: reason,
			BlastRadius: approval.BlastRadius(toolName, target, t.Category().String(), t.MaxRisk().String(), params),
			RequestedBy: "mcp-driver",
		})
		if qerr != nil {
			// Fail CLOSED: if the request could not be made durable, we do not run
			// the gated action on the strength of an unrecorded approval.
			_ = s.audit.Record("approval_queue_error", map[string]any{
				"action": id, "tool": toolName, "target": target, "error": qerr.Error(), "source": "mcp",
			})
			return fmt.Sprintf("BLOCKED — the approval queue could not record this request (%v), so the gated action was not run.", qerr), true, nil, nil
		}
		approvalID = req.ID
		_ = s.audit.Record("approval_requested", map[string]any{
			"action": id, "approval_id": req.ID, "tool": toolName, "target": target,
			"risk": req.Risk, "category": req.Category, "guard_reason": req.GuardReason,
			"blast_radius": req.BlastRadius, "asks": req.Asks, "status": string(req.Status), "source": "mcp",
		})

		switch {
		case req.Status == approval.StatusApproved:
			// Already cleared, possibly in another process while this driver was
			// down. Spend the approval and continue.
			if _, err := s.approvals.Consume(req.ID); err != nil {
				return fmt.Sprintf("BLOCKED — approval %s could not be claimed: %v", req.ID, err), true, nil, nil
			}
			_ = s.audit.Record("approval_granted", map[string]any{
				"action": id, "approval_id": req.ID, "tool": toolName, "target": target,
				"approver": req.DecidedBy, "decided_at": req.DecidedAt.UTC(), "note": req.DecisionNote,
				"relayed": false, "source": "mcp",
			})
			needApproval = false

		case req.Status == approval.StatusDenied:
			// A recorded refusal is an answer, not an absence of one. Honour it
			// instead of asking the owner the same question again; they can change
			// their mind out-of-band (tyto approvals approve <id>).
			_ = s.audit.Record("approval_refused", map[string]any{
				"action": id, "approval_id": req.ID, "tool": toolName, "target": target,
				"approver": req.DecidedBy, "decided_at": req.DecidedAt.UTC(), "note": req.DecisionNote, "source": "mcp",
			})
			return fmt.Sprintf("REFUSED — the operator already declined this exact action (%s).\n\n%s\nDo not re-ask: pick a different approach, or have the operator change the decision out-of-band with `tyto approvals approve %s`.",
				req.ID, approval.Justify(req), req.ID), false, nil, nil

		case approved:
			// The driver is relaying a sign-off it obtained from the human through
			// its own client (the MCP client's permission prompt) — the pre-D1
			// path, unchanged in trust. Record it as a relay so the audit never
			// claims the owner typed it here.
			rec, err := s.approvals.Decide(req.ID, "operator-via-agent", true, "relayed as approve=true by the MCP driver")
			if err == nil {
				_, err = s.approvals.Consume(rec.ID)
			}
			if err != nil {
				return fmt.Sprintf("BLOCKED — approval %s could not be recorded: %v", req.ID, err), true, nil, nil
			}
			_ = s.audit.Record("approval_granted", map[string]any{
				"action": id, "approval_id": rec.ID, "tool": toolName, "target": target,
				"approver": rec.DecidedBy, "decided_at": rec.DecidedAt.UTC(), "note": rec.DecisionNote,
				"relayed": true, "source": "mcp",
			})
			needApproval = false

		default:
			_ = s.audit.Record("approval_required", map[string]any{
				"action": id, "approval_id": req.ID, "tool": toolName, "target": target,
				"reason": req.GuardReason, "asks": req.Asks, "source": "mcp",
			})
			return fmt.Sprintf("BLOCKED — human approval required: %s\n\n%s\nThis request is now DURABLE as %s. Three ways to clear it, all equivalent:\n  • re-call this tool with approve=true once the human has authorized it;\n  • call tyto_approve{id: %q} after the operator says yes;\n  • the operator runs `tyto approvals approve %s` out-of-band — you can be killed and reconnect, the approval waits for you.\nUse tyto_pending{} to see everything waiting. Do not retry without an answer.",
				req.GuardReason, approval.Justify(req), req.ID, req.ID, req.ID), false, nil, nil
		}
	}

	// 3. Execute. Replay any established session cookie for this host.
	// Params are redacted by NAME: the MCP door is the one a frontier model
	// drives, so it is the likeliest place for a recovered credential to be
	// passed straight into the next action (see audit/secrets.go).
	arec := map[string]any{"action": id, "tool": toolName, "target": target,
		"params": audit.RedactParams(params), "source": "mcp"}
	if approvalID != "" {
		// request -> decision -> execution, linked by one id across all three
		// audit records (D1).
		arec["approval_id"] = approvalID
	}
	_ = s.audit.Record("action", arec)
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
		return fmt.Sprintf("tool %q errored: %v", toolName, err), true, nil, nil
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
	// Same rule as the engine's commit phase: a tool with no HTTP traffic to
	// bind gets its command transcript recorded as proof, so a non-HTTP finding
	// is evidence-backed rather than an assertion the evidence contract has to
	// downgrade.
	if s.evidence != nil && len(exchangeIDs) == 0 && len(res.Findings) > 0 {
		ids := make([]string, 0, len(res.Findings))
		for _, f := range res.Findings {
			ids = append(ids, f.ID)
		}
		evidence.BindTranscriptProof(s.evidence, toolName, a.Target, id, res.Output, ids)
	}
	// ctf mode: collect flag candidates out of what this action captured, with
	// the provenance that says where each one came from. A no-op on a client
	// engagement.
	s.sweepForFlags(toolName, target, id, params, &res)

	var newFindings, newAssets, newCreds int
	for _, f := range res.Findings {
		if len(exchangeIDs) > 0 {
			s.evidence.Associate(f.ID, exchangeIDs...)
		}
		// Through core: the event log is this engagement's source of truth, and
		// the in-memory state is its projection. A write that the log refuses is
		// a write the world model must not accept either, so it is reported to
		// the driver rather than swallowed.
		isNew, err := s.core.ObserveFinding(s.state, f)
		if err != nil {
			return fmt.Sprintf("audit write failed, refusing to record the result: %v", err), true, nil, nil
		}
		if isNew {
			newFindings++
		}
	}
	for i := range res.Assets {
		isNew, err := s.core.ObserveAsset(s.state, res.Assets[i])
		if err != nil {
			return fmt.Sprintf("audit write failed, refusing to record the result: %v", err), true, nil, nil
		}
		if isNew {
			newAssets++
		}
	}
	for _, c := range res.Credentials {
		// core appends the recovery REDACTED and keeps the plaintext only in the
		// in-process state the report reads. See core.CredentialEvent.
		isNew, err := s.core.ObserveCredential(s.state, c)
		if err != nil {
			return fmt.Sprintf("audit write failed, refusing to record the result: %v", err), true, nil, nil
		}
		if isNew {
			newCreds++
		}
	}
	if res.Session != nil && res.Session.Cookie != "" {
		s.sessions[hostKey(res.Session.Host)] = res.Session.Cookie
	}
	// A DEMONSTRATED session (item F3) is a typed fact the capability ledger
	// reads, so it is folded into state here, on the same path as a credential.
	// Audited by HANDLE: which credential opened which door, without the
	// credential.
	for _, p := range res.ProvenSessions {
		if !s.state.AddProvenSession(p) {
			continue
		}
		_ = s.audit.Record("session_proven", map[string]any{
			"action": id, "tool": res.Tool, "subject": p.Username, "target": p.Target,
			"surface": p.Surface, "protected": p.Protected, "cred_handle": p.CredHandle,
			"discriminator": p.Discriminator, "source": "mcp",
		})
	}
	_ = s.audit.Record("result", map[string]any{
		"action": id, "success": res.Success, "output": res.Output,
		"findings": len(res.Findings), "assets": len(res.Assets), "source": "mcp",
	})

	// 5. Budget the reply. The complete output is already in the audit record
	//    above; keep the full result drillable and hand the driver a summary that
	//    fits its context window (A4).
	s.results.put(storedResult{id: id, tool: toolName, target: target, res: res})
	return s.summarize(id, toolName, target, res, newFindings, newAssets, newCreds), false, &res, exchangeIDs
}

func dur(res action.Result) string {
	if res.StartedAt.IsZero() || res.FinishedAt.IsZero() {
		return ""
	}
	return res.FinishedAt.Sub(res.StartedAt).Round(time.Millisecond).String()
}
