package approval

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// BlastRadius is a deterministic, one-line statement of how far an action can
// reach, derived from the guard's AUTHORITATIVE category and risk plus the
// concrete request. It is descriptive only: it never decides anything, and
// nothing here can change a verdict. Its job is that the owner can answer
// "should this run?" from one screen instead of reading adapter source.
//
// It reads the real request (the kali `command`, the target shape) rather than
// the tool's self-description, so an owner clearing a gate sees what will
// actually happen.
func BlastRadius(tool, target, category, risk string, params map[string]string) string {
	reach := targetReach(target)
	var effect string
	switch strings.ToLower(strings.TrimSpace(category)) {
	case "recon":
		effect = "reads/observes only; no state change on the target"
	case "scan":
		effect = "sends probe traffic; may be logged and may trip IDS, but changes no state"
	case "exploit":
		effect = "attempts to change the target's execution state — can crash the service or leave artefacts"
	case "post-exploit":
		effect = "acts with already-obtained access: can read, move or persist on the target"
	case "identity":
		effect = "touches authentication — can lock accounts out or trip credential alarms"
	case "dos":
		effect = "degrades or denies availability"
	default:
		effect = "effect not classified by the taxonomy; treat as state-changing"
	}
	parts := []string{"reaches " + reach, effect}
	if cmd := strings.TrimSpace(params["command"]); cmd != "" {
		parts = append(parts, "runs this command line inside the execution backend: "+oneLine(cmd))
	}
	if r := strings.TrimSpace(risk); r != "" {
		parts = append(parts, "guard risk tier: "+r)
	}
	return strings.Join(parts, "; ") + "."
}

// targetReach describes the breadth of a target string without resolving
// anything (this package does no I/O).
func targetReach(target string) string {
	t := strings.TrimSpace(target)
	switch {
	case t == "":
		return "an unspecified target"
	case strings.Contains(t, "/") && !strings.Contains(t, "://"):
		return "every host in " + t
	case strings.HasPrefix(t, "*."):
		return "every host under " + t
	case strings.Contains(t, "://"):
		return "the single URL " + t
	default:
		return "the single host " + t
	}
}

func oneLine(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	const max = 300
	if len(s) > max {
		return s[:max] + "…"
	}
	return s
}

// Justify renders the whole case for one gated request in one screen: who asked,
// what exactly will run, which rule gated it, the blast radius, and — if it has
// been answered — who answered and when. Snapshot-tested, because this text is
// the thing the owner actually decides on.
func Justify(r Request) string {
	var b strings.Builder
	fmt.Fprintf(&b, "APPROVAL %s — %s\n", r.ID, r.Status)
	fmt.Fprintf(&b, "  action      %s (%s, risk %s) against %s\n", r.Tool, orNone(r.Category), orNone(r.Risk), orNone(r.Target))
	if len(r.Params) > 0 {
		keys := make([]string, 0, len(r.Params))
		for k := range r.Params {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(&b, "  param       %s = %s\n", k, oneLine(r.Params[k]))
		}
	}
	fmt.Fprintf(&b, "  asked by    %s at %s (asked %s)\n", orNone(r.RequestedBy), stamp(r.RequestedAt), plural(r.Asks, "time"))
	if r.ActionID != "" {
		fmt.Fprintf(&b, "  audit id    %s\n", r.ActionID)
	}
	fmt.Fprintf(&b, "  why gated   %s\n", orNone(r.GuardReason))
	fmt.Fprintf(&b, "  blast radius %s\n", orNone(r.BlastRadius))
	if r.Rationale != "" {
		fmt.Fprintf(&b, "  rationale   %s\n", oneLine(r.Rationale))
	}
	switch r.Status {
	case StatusApproved:
		fmt.Fprintf(&b, "  cleared by  %s at %s%s\n", orNone(r.DecidedBy), stamp(r.DecidedAt), note(r.DecisionNote))
	case StatusDenied:
		fmt.Fprintf(&b, "  refused by  %s at %s%s\n", orNone(r.DecidedBy), stamp(r.DecidedAt), note(r.DecisionNote))
	case StatusExecuted:
		fmt.Fprintf(&b, "  cleared by  %s at %s%s\n", orNone(r.DecidedBy), stamp(r.DecidedAt), note(r.DecisionNote))
		fmt.Fprintf(&b, "  executed    %s (this approval is spent)\n", stamp(r.ExecutedAt))
	default:
		b.WriteString("  waiting on  a human decision — the action will not run until then\n")
	}
	return b.String()
}

func orNone(s string) string {
	if strings.TrimSpace(s) == "" {
		return "(none)"
	}
	return s
}

func note(s string) string {
	if strings.TrimSpace(s) == "" {
		return ""
	}
	return " — " + oneLine(s)
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return "(not yet)"
	}
	return t.UTC().Format(time.RFC3339)
}

func plural(n int, unit string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", unit)
	}
	return fmt.Sprintf("%d %ss", n, unit)
}
