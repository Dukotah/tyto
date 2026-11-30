package mcpsrv

import (
	"fmt"
	"sort"
	"strings"

	"github.com/dukotah/tyto/internal/tool"
)

func (s *Server) scopeText() string {
	e := s.eng
	var b strings.Builder
	fmt.Fprintf(&b, "Engagement: %s\nClient: %s\n", e.ID, e.Client)
	authDesc := "client-signed grant"
	if e.Authorization.SelfAttested() {
		authDesc = "self-attested (operator owns/controls the targets)"
	}
	fmt.Fprintf(&b, "Authorization: %s\n", authDesc)
	fmt.Fprintf(&b, "Max risk ceiling: %s\n", e.RoE.MaxRisk)
	if len(e.RoE.AllowedCategories) > 0 {
		fmt.Fprintf(&b, "Allowed categories: %s\n", strings.Join(e.RoE.AllowedCategories, ", "))
	}
	if len(e.RoE.ForbiddenCategories) > 0 {
		fmt.Fprintf(&b, "Forbidden categories: %s\n", strings.Join(e.RoE.ForbiddenCategories, ", "))
	}
	b.WriteString("\nIn scope:\n")
	if len(e.Scope.InScope) == 0 {
		b.WriteString("  (none)\n")
	}
	for _, t := range e.Scope.InScope {
		fmt.Fprintf(&b, "  - %s\n", t.Value)
	}
	b.WriteString("\nEvery tyto_execute / tyto_kali target is checked against this scope and these rules. Out-of-scope or over-ceiling actions are denied.\n")
	return b.String()
}

func (s *Server) listToolsText() string {
	names := s.reg.Names()
	sort.Strings(names)
	var b strings.Builder
	fmt.Fprintf(&b, "%d tools armed (name — category — risk ceiling):\n\n", len(names))
	for _, n := range names {
		t, ok := s.reg.Get(n)
		if !ok {
			continue
		}
		gate := ""
		if ag, ok := t.(tool.ApprovalGater); ok && ag.NeedsApproval(map[string]string{"command": "x"}) {
			gate = "  [approval-gated for mutating use]"
		}
		fmt.Fprintf(&b, "  %-14s %-10s %s%s\n", n, t.Category(), t.MaxRisk(), gate)
	}
	b.WriteString("\nRun one with tyto_execute {tool, target, params}. For anything not listed, use tyto_kali to run an arbitrary Kali command.\n")
	return b.String()
}

func (s *Server) findingsText() string {
	var b strings.Builder
	findings := s.state.Findings()
	assets := s.state.Assets()
	creds := s.state.Credentials()
	fmt.Fprintf(&b, "Knowledge so far: %d finding(s), %d asset(s), %d credential(s).\n", len(findings), len(assets), len(creds))
	if len(findings) > 0 {
		b.WriteString("\nFindings:\n")
		for _, f := range findings {
			mark := ""
			if f.Validated {
				mark = " [validated]"
			}
			fmt.Fprintf(&b, "  - [%s] %s (%s)%s\n", f.Severity.String(), f.Title, f.Target, mark)
		}
	}
	if len(assets) > 0 {
		b.WriteString("\nAssets:\n")
		for _, a := range assets {
			fmt.Fprintf(&b, "  - %s: %s\n", a.Type, a.Value)
		}
	}
	if len(creds) > 0 {
		b.WriteString("\nCredentials (redacted):\n")
		for _, c := range creds {
			r := c.Redacted()
			fmt.Fprintf(&b, "  - %v\n", r)
		}
	}
	return b.String()
}

// stateText renders the capability ledger (F2): what the run can now DO, the
// capability tiers it has crossed, and the chains recorded so far. Capabilities
// are the planning vocabulary a chain's preconditions are written in, so this is
// the view a driver should read before proposing a chain stage.
func (s *Server) stateText() string {
	var b strings.Builder
	l := s.Ledger()
	caps := l.Capabilities()
	depth, max, rungs := l.Depth()

	b.WriteString("CAPABILITY LEDGER — what this run can now do\n\n")
	if len(caps) == 0 {
		b.WriteString("  (nothing yet: no assets enumerated, no chain stage has gained anything)\n")
	}
	for _, c := range caps {
		line := fmt.Sprintf("  %-16s tier=%-9s", c.Kind, c.Tier)
		if c.Target != "" {
			line += " on " + c.Target
		}
		if c.Subject != "" {
			line += " as " + c.Subject
		}
		line += "  [" + c.Source + "]"
		b.WriteString(line + "\n")
		if c.Note != "" {
			b.WriteString("      " + c.Note + "\n")
		}
	}

	fmt.Fprintf(&b, "\nCHAIN DEPTH: %d/%d capability tiers crossed\n", depth, max)
	for _, r := range rungs {
		mark := "  "
		switch {
		case r.Counted:
			mark = "x "
		case r.Held:
			mark = "! "
		}
		line := fmt.Sprintf("  [%s] %s", strings.TrimSpace(mark), r.Tier)
		if r.Held && !r.Counted {
			line += fmt.Sprintf(" — held but BLOCKED: requires %s, not crossed", r.Requires)
		}
		b.WriteString(line + "\n")
	}

	fmt.Fprintf(&b, "\nCHAINS RECORDED: %d\n", len(s.chains))
	for _, c := range s.chains {
		fmt.Fprintf(&b, "  %s (%s): %d/%d stages succeeded, depth %d/%d\n",
			c.ID, c.Name, c.Succeeded(), len(c.Stages), c.Depth, c.MaxDepth)
		for _, st := range c.Stages {
			fmt.Fprintf(&b, "    %-10s %-10s %s\n", st.ID, st.Status, st.Action.Tool)
		}
	}
	b.WriteString("\nPlan against the capabilities above, not finding titles: a chain stage " +
		"whose required capability is not listed is skipped before it runs.\n")
	return b.String()
}
