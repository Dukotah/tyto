package mcpsrv

// Item A6 — approval as a first-class MCP flow. Before this, the only approval
// surface was the `approve:true` parameter on tyto_execute/tyto_kali: the driver
// could not see what was waiting, could not clear something it had asked for
// earlier, and a gate it hit before a disconnect was simply lost. tyto_pending
// and tyto_approve make the gate a durable object the driver can enumerate and
// the owner can clear from anywhere.
//
// Trust note, stated plainly: tyto_approve is exactly as trusted as the
// pre-existing `approve:true` parameter — no more, no less. Both are the DRIVER
// relaying a sign-off it obtained from the human through its own client (the MCP
// client's own permission prompt for the tool call). Neither is the guard, and
// neither can clear a Deny: the guard is re-evaluated in full before the
// approved action runs. A relayed decision is recorded as relayed:true in the
// audit so the trail never claims the owner typed it at the server, and the
// out-of-band path (`tyto approvals approve`, run by the owner on their own
// terminal) is recorded under their own name instead.

import (
	"fmt"
	"strings"

	"github.com/dukotah/tyto/internal/approval"
)

// pendingText lists every gated request waiting on a human, each with its full
// justification, so the driver can report the queue instead of re-asking.
func (s *Server) pendingText() (string, bool) {
	recs := s.approvals.Pending()
	open := s.approvals.OpenQuestions()
	var b strings.Builder
	if len(recs) == 0 {
		b.WriteString("No gated actions are waiting on a human.\n")
	} else {
		fmt.Fprintf(&b, "%d gated action(s) waiting on a human decision:\n\n", len(recs))
		for _, r := range recs {
			b.WriteString(approval.Justify(r))
			b.WriteString("\n")
		}
		b.WriteString("Clear one with tyto_approve{id} once the operator has authorized it, or the\n" +
			"operator can run `tyto approvals approve <id>` out-of-band. The approval is\n" +
			"durable: it waits for you across a disconnect, and the Scope Guard is\n" +
			"re-checked when the action finally runs.\n")
	}
	if len(open) > 0 {
		fmt.Fprintf(&b, "\nAlso waiting: %d unanswered operator question(s) — poll them with tyto_ask_operator.\n", len(open))
		for _, q := range open {
			fmt.Fprintf(&b, "  %s [%s] %s\n", q.ID, q.Kind, q.Question)
		}
	}
	return b.String(), false
}

// approveText records a human decision on one queued request. It does not run
// anything: the action runs on its next attempt, after the guard has been
// re-evaluated from scratch.
func (s *Server) approveText(id, by, note string, approve bool) (string, bool) {
	id = strings.TrimSpace(id)
	if id == "" {
		return "ERROR: 'id' is required — call tyto_pending{} to see the waiting requests and their ids.", true
	}
	if _, ok := s.approvals.Get(id); !ok {
		return fmt.Sprintf("ERROR: no approval request %q is in the queue. Call tyto_pending{} for the current ids.", id), true
	}
	// An approval relayed through the driver is always attributed as a relay. A
	// `by` string supplied by the driver is recorded as a claim about who signed
	// off, never as proof, and never replaces the relay label.
	approver := "operator-via-agent"
	if b := strings.TrimSpace(by); b != "" {
		approver = "operator-via-agent (" + oneLineArg(b) + ")"
	}
	rec, err := s.approvals.Decide(id, approver, approve, strings.TrimSpace(note))
	if err != nil {
		return fmt.Sprintf("ERROR: %v", err), true
	}
	kind := "approval_granted"
	if !approve {
		kind = "approval_refused"
	}
	_ = s.audit.Record(kind, map[string]any{
		"approval_id": rec.ID, "action": rec.ActionID, "tool": rec.Tool, "target": rec.Target,
		"approver": rec.DecidedBy, "decided_at": rec.DecidedAt.UTC(), "note": rec.DecisionNote,
		"relayed": true, "source": "mcp-tyto_approve",
	})
	var b strings.Builder
	b.WriteString(approval.Justify(rec))
	if approve {
		fmt.Fprintf(&b, "\nRecorded (as a driver relay). Re-attempt the action now — %s %s against %s — and it will run once; the Scope Guard is re-checked first, and this approval is then spent.\n",
			"the gated call was", rec.Tool, rec.Target)
	} else {
		b.WriteString("\nRecorded as refused. Do not retry this exact action: pick a different approach.\n")
	}
	return b.String(), false
}

// oneLineArg flattens an operator-supplied string so a multi-line argument
// cannot forge extra lines inside a rendered record.
func oneLineArg(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 120 {
		return s[:120] + "…"
	}
	return s
}
