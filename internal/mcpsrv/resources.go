package mcpsrv

import (
	"fmt"
	"strings"

	"github.com/dukotah/tyto/internal/methodology"
)

// MCP resources: methodology phases and class playbooks (item A10)
// ----------------------------------------------------------------
// MCP has two surfaces, and tyto was only using one of them. Tools are actions
// the driver TAKES; resources are material the driver READS. Everything the
// arsenal does is an action, but an operating procedure is not: "how to work an
// authz bug end to end" is reference material, and modelling it as a tool would
// mean the driver had to call something — and pay for the whole reply — to find
// out whether it wanted it.
//
// So the methodology ships as resources: one per PTES phase, generated from the
// embedded catalog so it cannot drift from what the planner actually
// recommends, plus one per vulnerability class, written as tyto's own
// procedure. The driver lists them for free and pulls the one it needs.
//
// URIs are stable and readable:
//
//	tyto://playbook/<slug>          the class playbooks (api-recon, authz, ...)
//	tyto://methodology/phase/<name> one PTES phase and its techniques
//	tyto://methodology/phases       the phase index
//
// Resources are read-only reference text. Nothing here admits an action, and
// nothing here is a channel for the guard: a playbook that describes a gated
// step still gets that step gated when the driver tries it.

const (
	playbookURIPrefix = "tyto://playbook/"
	phaseURIPrefix    = "tyto://methodology/phase/"
	phaseIndexURI     = "tyto://methodology/phases"
)

// ResourceManifest is the MCP resources/list payload.
func ResourceManifest() []map[string]any {
	var out []map[string]any
	for _, p := range methodology.Playbooks() {
		out = append(out, map[string]any{
			"uri":         playbookURIPrefix + p.Slug,
			"name":        "Playbook: " + p.Title,
			"description": p.Summary,
			"mimeType":    "text/markdown",
		})
	}
	out = append(out, map[string]any{
		"uri":         phaseIndexURI,
		"name":        "Methodology: phase index",
		"description": "Every PTES phase tyto's methodology uses, its purpose and how many techniques it holds.",
		"mimeType":    "text/markdown",
	})
	for _, ph := range methodology.Phases() {
		out = append(out, map[string]any{
			"uri":  phaseURIPrefix + ph.Name,
			"name": "Methodology phase: " + ph.Name,
			"description": fmt.Sprintf("The %d technique(s) in the %s phase, each with the tool that performs it and why it exists.",
				len(ph.Techniques), ph.Name),
			"mimeType": "text/markdown",
		})
	}
	return out
}

// ReadResource returns the markdown behind a resource URI.
func ReadResource(uri string) (string, error) {
	u := strings.TrimSpace(uri)
	switch {
	case strings.HasPrefix(u, playbookURIPrefix):
		slug := strings.TrimPrefix(u, playbookURIPrefix)
		p, ok := methodology.PlaybookBySlug(slug)
		if !ok {
			return "", fmt.Errorf("unknown playbook %q — list resources for the available ones", slug)
		}
		return p.Body, nil
	case u == phaseIndexURI:
		return renderPhaseIndex(), nil
	case strings.HasPrefix(u, phaseURIPrefix):
		name := strings.TrimPrefix(u, phaseURIPrefix)
		ph, ok := methodology.PhaseByName(name)
		if !ok {
			return "", fmt.Errorf("unknown methodology phase %q — list resources for the available ones", name)
		}
		return ph.RenderPhase(), nil
	}
	return "", fmt.Errorf("unknown resource %q", uri)
}

// renderPhaseIndex is the phase listing, generated from the catalog.
func renderPhaseIndex() string {
	var b strings.Builder
	b.WriteString("# Methodology — phases\n\n")
	b.WriteString("tyto's technique catalog is organized by PTES phase. The planner ranks the phases that produce findings first; this listing is in that order.\n\n")
	for _, ph := range methodology.Phases() {
		fmt.Fprintf(&b, "- **%s** (%d techniques) — `%s%s`\n", ph.Name, len(ph.Techniques), phaseURIPrefix, ph.Name)
	}
	b.WriteString("\nPer-class operating procedures are the `tyto://playbook/...` resources.\n")
	return b.String()
}
