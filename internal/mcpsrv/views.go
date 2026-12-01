package mcpsrv

import (
	"fmt"
	"sort"
	"strings"

	"github.com/dukotah/tyto/internal/action"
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
	// Point the driver at the methodology resources (item A10). A driver that
	// never lists MCP resources would otherwise never find the playbooks.
	b.WriteString("Operating procedures are served as MCP resources: tyto://playbook/run-loop first, then the per-class playbooks (api-recon, authz, injection, secrets, cloud-enum, ad-enum, tls-transport) and tyto://methodology/phases.\n")
	return b.String()
}

// listToolsText is the arsenal INDEX (item A2). It used to print one line per
// armed tool — name, category, risk ceiling — which is five hundred tokens of
// inventory the driver pays for on every session whether it needs a tool or not.
// The index now names the categories and their sizes; the names inside one
// category come back from tyto_list_tools{category}, and the right tool for a
// task comes back from tyto_find_tools{intent}. Nothing is hidden and nothing is
// gated differently: this is purely what the driver READS first.
func (s *Server) listToolsText(category string) string {
	names := s.reg.Names()
	sort.Strings(names)

	type bucket struct {
		names []string
		risk  action.RiskLevel
	}
	buckets := map[string]*bucket{}
	var gated []string
	for _, n := range names {
		t, ok := s.reg.Get(n)
		if !ok {
			continue
		}
		c := t.Category().String()
		b := buckets[c]
		if b == nil {
			b = &bucket{}
			buckets[c] = b
		}
		b.names = append(b.names, n)
		if t.MaxRisk() > b.risk {
			b.risk = t.MaxRisk()
		}
		if ag, ok := t.(tool.ApprovalGater); ok && ag.NeedsApproval(map[string]string{"command": "x"}) {
			gated = append(gated, n)
		}
	}
	cats := make([]string, 0, len(buckets))
	for c := range buckets {
		cats = append(cats, c)
	}
	sort.Strings(cats)

	var b strings.Builder
	if want := strings.ToLower(strings.TrimSpace(category)); want != "" {
		bk := buckets[want]
		if bk == nil {
			fmt.Fprintf(&b, "No armed tool is in category %q. Categories: %s\n", want, strings.Join(cats, ", "))
			return b.String()
		}
		fmt.Fprintf(&b, "%s (%d, risk <= %s): %s\n", want, len(bk.names), bk.risk, strings.Join(bk.names, ", "))
		fmt.Fprintf(&b, "Detail for one: tyto_find_tools{intent:\"<name>\"}. Run: tyto_execute{tool,target,params}.\n")
		return b.String()
	}

	fmt.Fprintf(&b, "%d tools armed, by guard category:\n", len(names))
	for _, c := range cats {
		fmt.Fprintf(&b, "  %s: %d (risk <= %s)\n", c, len(buckets[c].names), buckets[c].risk)
	}
	if len(gated) > 0 {
		fmt.Fprintf(&b, "Approval-gated when mutating: %s\n", strings.Join(gated, ", "))
	}
	b.WriteString("Pick a tool: tyto_find_tools{intent:\"what you want to do\"}.\n")
	b.WriteString("Names in one category: tyto_list_tools{category}. Anything unlisted: tyto_kali.\n")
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

// capabilityText renders the capability ledger (F2): what the run can now DO, the
// capability tiers it has crossed, and the chains recorded so far. Capabilities
// are the planning vocabulary a chain's preconditions are written in, so this is
// the view a driver should read before proposing a chain stage.
func (s *Server) capabilityText() string {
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
