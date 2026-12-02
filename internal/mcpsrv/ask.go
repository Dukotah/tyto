package mcpsrv

// Item A9 — tyto_ask_operator, a structured question channel. The failure mode
// it removes: a driver that needs a credential, a scope clarification or a
// go/no-go, and has no way to ask, invents one — it guesses a password, assumes
// a host is in scope, or decides for itself that an intrusive step is wanted.
// Now it asks, the run BLOCKS on the answer, and both halves are audited.
//
// Blocking, concretely: the handler never fabricates an answer and never returns
// one that does not exist. An unanswered question returns a WAITING reply
// telling the driver to stop and poll, so the next step cannot proceed on a
// guess. The question is durable — the owner answers with
// `tyto approvals answer <id> "<answer>"` from their own terminal, possibly
// after the driver has been restarted — and the same call then returns it.
//
// This adds NO gate. Asking is not an action: it touches no target, passes no
// tool through the guard, and cannot deny anything. It is a channel that exists
// so the driver has an alternative to guessing.

import (
	"fmt"
	"strings"

	"github.com/dukotah/tyto/internal/approval"
	"github.com/dukotah/tyto/internal/audit"
)

// askOperatorText asks the operator a question, or collects the answer to one
// already asked. An id alone polls; a question text asks (and re-asking the same
// text polls the same record rather than queueing a duplicate).
func (s *Server) askOperatorText(id, kind, question, qcontext string) (string, bool) {
	id, question = strings.TrimSpace(id), strings.TrimSpace(question)
	if id == "" && question == "" {
		return "ERROR: pass 'question' to ask the operator something, or 'id' to collect the answer to a question you already asked.", true
	}

	// Poll-by-id path.
	if question == "" {
		rec, ok := s.approvals.GetQuestion(id)
		if !ok {
			return fmt.Sprintf("ERROR: no operator question %q was ever asked. Ask it with tyto_ask_operator{question}.", id), true
		}
		return s.questionReply(rec, false), false
	}

	rec, created, err := s.approvals.AskQuestion(kind, question, qcontext, "mcp-driver")
	if err != nil {
		// Fail closed on the honest side: if the question could not be made
		// durable, say so rather than let the driver proceed as if it had asked.
		return fmt.Sprintf("ERROR: the question could not be recorded (%v), so the operator has NOT been asked. Do not proceed on an assumption.", err), true
	}
	if created {
		_ = s.audit.Record("operator_question", map[string]any{
			"question_id": rec.ID, "kind": rec.Kind, "question": rec.Question,
			"context": rec.Context, "asked_by": rec.AskedBy, "asked_at": rec.AskedAt.UTC(),
			"source": "mcp",
		})
	}
	return s.questionReply(rec, created), false
}

// questionReply renders the WAITING or ANSWERED reply, and audits an answer the
// first time it is collected. A credential answer is audited as a redacted
// handle (sha256 + last 4), never in plaintext.
func (s *Server) questionReply(rec approval.Question, created bool) string {
	if !rec.Answered() {
		var b strings.Builder
		if created {
			fmt.Fprintf(&b, "WAITING on the operator — question %s recorded [%s].\n", rec.ID, rec.Kind)
		} else {
			fmt.Fprintf(&b, "WAITING on the operator — question %s is still unanswered [%s].\n", rec.ID, rec.Kind)
		}
		fmt.Fprintf(&b, "  asked: %s\n", rec.Question)
		if rec.Context != "" {
			fmt.Fprintf(&b, "  context: %s\n", rec.Context)
		}
		b.WriteString("\nSTOP here on this thread. Do NOT invent an answer, a credential, a target or a\n" +
			"go-ahead — a guessed value is the one thing this channel exists to prevent.\n")
		fmt.Fprintf(&b, "The operator answers with `tyto approvals answer %s \"<answer>\"` (add --secret for a\n"+
			"credential); the question is durable, so it survives your restart. Collect it with\n"+
			"tyto_ask_operator{id: %q}. Work on something unblocked meanwhile, or stop.\n", rec.ID, rec.ID)
		return b.String()
	}

	data := map[string]any{
		"question_id": rec.ID, "kind": rec.Kind, "question": rec.Question,
		"answered_by": rec.AnsweredBy, "answered_at": rec.AnsweredAt.UTC(), "source": "mcp",
	}
	if rec.AnswerSecret {
		data["answer"] = audit.RedactSecret(rec.Answer)
	} else {
		data["answer"] = rec.Answer
	}
	_ = s.audit.Record("operator_answer", data)

	var b strings.Builder
	fmt.Fprintf(&b, "ANSWERED by %s at %s — question %s [%s]\n", rec.AnsweredBy, rec.AnsweredAt.UTC().Format("2006-01-02T15:04:05Z"), rec.ID, rec.Kind)
	fmt.Fprintf(&b, "  asked:  %s\n", rec.Question)
	fmt.Fprintf(&b, "  answer: %s\n", rec.Answer)
	if rec.AnswerSecret {
		b.WriteString("\nThis answer is marked secret: it is in the audit log only as a redacted handle.\n" +
			"Use it, do not repeat it back in your own output.\n")
	}
	b.WriteString("\nUse this answer as given. If it does not resolve the question, ask a new, more\nspecific one rather than filling the gap yourself.\n")
	return b.String()
}
