package chain

import (
	"fmt"
	"strings"
)

// Markdown renders the chain as the report's exploitation-chain section: the
// stage ladder with each stage's precondition, verdict and gained capability,
// the capability ledger, and the measured depth. A denied or held stage is shown
// as prominently as a successful one — a chain that was stopped at a boundary is
// exactly the thing an operator needs to see.
func Markdown(chains []*Chain) string {
	if len(chains) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("## Exploitation chains\n\n")
	for _, c := range chains {
		fmt.Fprintf(&b, "### %s\n\n", headline(c))
		fmt.Fprintf(&b, "Chain depth: **%d/%d** capability tiers crossed. %d of %d stages succeeded.\n\n",
			c.Depth, max(c.MaxDepth, MaxDepth()), c.Succeeded(), len(c.Stages))
		b.WriteString("| # | stage | precondition | action | verdict | outcome | gained |\n")
		b.WriteString("|---|-------|--------------|--------|---------|---------|--------|\n")
		for i, s := range c.Stages {
			fmt.Fprintf(&b, "| %d | %s | %s | `%s` → %s | %s | %s | %s |\n",
				i+1, cell(s.Name, s.ID), cell(reqList(s.Requires), "—"),
				s.Action.Tool, cell(s.Action.Target, "—"),
				cell(s.Verdict, "—"), string(s.Status), cell(gainedCell(s), "—"))
		}
		b.WriteString("\n")
		for _, s := range c.Stages {
			if s.Reason != "" && s.Status != StatusSucceeded {
				fmt.Fprintf(&b, "- **%s %s** — %s\n", s.ID, s.Status, s.Reason)
			}
		}
		for _, s := range c.Stages {
			if s.Preview != nil {
				fmt.Fprintf(&b, "\n**Blast-radius preview — stage %s**\n\n```\n%s```\n",
					s.ID, s.Preview.Summary())
			}
		}
		if len(c.Carried) > 0 {
			b.WriteString("\nState carried between stages: ")
			var keys []string
			for k := range c.Carried {
				keys = append(keys, k)
			}
			b.WriteString("`" + strings.Join(keys, "`, `") + "`\n")
		}
		if len(c.LedgerCaps) > 0 {
			b.WriteString("\n**Capability ledger** (what the run can now do)\n\n")
			b.WriteString("| capability | tier | target | subject | granted by |\n")
			b.WriteString("|------------|------|--------|---------|------------|\n")
			for _, cp := range c.LedgerCaps {
				fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", cp.Kind, cp.Tier,
					cell(cp.Target, "—"), cell(cp.Subject, "—"), cell(cp.Source, "—"))
			}
		}
		if len(c.Rungs) > 0 {
			b.WriteString("\n")
			for _, r := range c.Rungs {
				mark := " "
				switch {
				case r.Counted:
					mark = "x"
				case r.Held:
					mark = "!"
				}
				line := fmt.Sprintf("- [%s] %s", mark, r.Tier)
				if r.Held && !r.Counted {
					line += fmt.Sprintf(" — held but BLOCKED: requires %s, which was not crossed", r.Requires)
				}
				b.WriteString(line + "\n")
			}
		}
		b.WriteString("\n")
	}
	return b.String()
}

func headline(c *Chain) string {
	if strings.TrimSpace(c.Name) != "" {
		return c.Name
	}
	return c.ID
}

func cell(v, dflt string) string {
	if strings.TrimSpace(v) == "" {
		return dflt
	}
	return v
}

func reqList(rs []Requirement) string {
	if len(rs) == 0 {
		return ""
	}
	out := make([]string, 0, len(rs))
	for _, r := range rs {
		out = append(out, r.String())
	}
	return strings.Join(out, "; ")
}

// gainedCell renders the "gained" column from what the stage ACTUALLY got, not
// from what it declared it would get.
//
// The column used to print Stage.Gains regardless of status, so a stage the
// Scope Guard DENIED rendered as "| deny | denied | enumerate (recon) |" — a
// row that says, in the same breath, that the action was refused and that it
// gained something. The ledger and the depth number were always right; the
// human-facing table was the part that lied, and the table is the part a client
// reads. A declared gain is a claim the chain file makes about itself, and a
// chain file is written before the run.
//
// A stage that succeeded reports the capabilities the LEDGER ACCEPTED
// (Stage.Granted, recorded at grant time), which also correctly shows nothing
// for a capability that was merely re-proven. Anything else gets an explicit
// "none", because an empty cell reads as "not applicable" when the honest
// statement is "this stage gained nothing."
func gainedCell(s *Stage) string {
	if s.Status != StatusSucceeded {
		if len(s.Gains) == 0 {
			return ""
		}
		return "none"
	}
	if len(s.Granted) > 0 {
		return gainList(s.Granted)
	}
	if len(s.Gains) == 0 {
		return ""
	}
	return "none"
}

func gainList(gs []Capability) string {
	if len(gs) == 0 {
		return ""
	}
	out := make([]string, 0, len(gs))
	for _, g := range gs {
		t, _ := TierOf(g.Kind)
		out = append(out, fmt.Sprintf("%s (%s)", g.Kind, t))
	}
	return strings.Join(out, "; ")
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
