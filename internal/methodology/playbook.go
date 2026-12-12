package methodology

import (
	"embed"
	"fmt"
	"sort"
	"strings"
)

// Playbooks (item A10)
// --------------------
// The catalog in catalog.json says WHICH technique applies to which asset. It
// deliberately says nothing about how to work a vulnerability class end to end:
// the order, what each step depends on, what counts as evidence, when to stop.
// That knowledge used to live only in the operator's head and in the planner
// prompt's preamble, so a driver that had been compacted — or a fresh one — had
// to re-derive it.
//
// A playbook is that knowledge, written down, per class, and served to the
// driver on demand (as an MCP *resource*, not a tool: it is reference material
// to read, not an action to take). Each one is deliberately short enough to pull
// mid-run without crowding out the run itself.
//
// These are tyto's own methodology, written from this repository's catalog and
// its armed adapters. Each playbook names only tools this registry actually
// arms, and the package tests assert that against the catalog so a renamed or
// retired adapter cannot leave a playbook pointing at a dead end.

//go:embed playbooks/*.md
var playbookFS embed.FS

// Playbook is one class-level operating procedure.
type Playbook struct {
	// Slug is the stable identifier, and the last element of the resource URI.
	Slug string `json:"slug"`
	// Title is the one-line human name.
	Title string `json:"title"`
	// Summary is a one-sentence description, for a resource listing.
	Summary string `json:"summary"`
	// Tools are the armed adapters this playbook directs the driver to. They are
	// declared here rather than scraped from the prose so they can be checked.
	Tools []string `json:"tools"`
	// Body is the markdown.
	Body string `json:"body"`
}

// playbookMeta is the registry of playbooks: slug -> metadata. The body is read
// from the embedded file named <slug>.md.
var playbookMeta = []Playbook{
	{
		Slug:    "run-loop",
		Title:   "Running an engagement through this MCP server",
		Summary: "The operating loop: read the scope, re-orient from tyto_state, pick a tool by intent, execute with a rationale, act on a deny's remediation.",
		Tools:   []string{},
	},
	{
		Slug:    "api-recon",
		Title:   "API recon",
		Summary: "Turn an HTTP service into a parameter inventory: fingerprint, find the spec, crawl, then fuzz — recon that does not end in parameters is wasted.",
		Tools:   []string{"httpprobe", "apidocs", "graphqlcheck", "webcrawl", "jsmine", "spacrawl", "webdiscover", "dirfuzz", "ffuf", "gobuster", "httpmethods", "httpfetch"},
	},
	{
		Slug:    "authz",
		Title:   "Authorization and access control",
		Summary: "Build the identity matrix and prove who may see what: vary the IDENTITY at a fixed object, vary the OBJECT ID under one identity, then the protocol and session mechanics that decide escalation.",
		Tools:   []string{"login", "credreuse", "defaultcreds", "authmatrix", "idorprobe", "accesscontrol", "jsmine", "jwtcheck", "oidccheck", "cookieaudit", "corscheck", "redircheck"},
	},
	{
		Slug:    "injection",
		Title:   "Injection",
		Summary: "Find input that crosses into an interpreter — template, SQL, shell, browser — and prove it, including the blind half that needs an out-of-band witness.",
		Tools:   []string{"webcrawl", "jsmine", "webinject", "domsink", "ssti", "sqlmap", "sqliexploit", "cmdexec", "oobcheck", "nucleiscan", "nikto"},
	},
	{
		Slug:    "secrets",
		Title:   "Secrets and exposure",
		Summary: "The cheap, passive, disproportionately high-impact class: served .git, JS bundles, response sweeps, error-page disclosure, DNS and dependencies.",
		Tools:   []string{"dotgit", "jsmine", "secretscan", "sourcemap", "webcheck", "apidocs", "webdiscover", "infoleak", "dnsenum", "emailsec", "trivyscan"},
	},
	{
		Slug:    "cloud-enum",
		Title:   "Cloud and external surface enumeration",
		Summary: "Map the footprint past the given host — subdomains, danglers, provider edge, server-side request reach — and be explicit about what needs tyto_kali.",
		Tools:   []string{"subfinder", "dnsenum", "gobuster", "subtakeover", "httpprobe", "whatweb", "oobcheck", "cloudmeta", "cloudconf"},
	},
	{
		Slug:    "ad-enum",
		Title:   "Active Directory and identity enumeration",
		Summary: "Read-only domain enumeration from one Windows host: shares, directory principals, SPN-bearing accounts, the password policy that bounds any guessing, and the shortest path from what you own to Domain Admins.",
		Tools:   []string{"portscan", "smbenum", "ldapenum", "kerberoast", "adpath", "hydra", "defaultcreds"},
	},
	{
		Slug:    "k8s-registry",
		Title:   "Kubernetes and container-registry exposure",
		Summary: "The orchestration layer as its own surface: an apiserver that answers an anonymous read, a pod spec that is an escape, an open registry, and the build-time secrets its layers keep forever.",
		Tools:   []string{"k8sposture", "registryscan", "trivyscan", "secretscan", "cvematch", "portscan"},
	},
	{
		Slug:    "logic-race",
		Title:   "Business logic and race conditions",
		Summary: "The class with no payload: inventory the rationed operations, quote the rule, then break it — TOCTOU double-spend with a bounded concurrent burst, and the refutations that keep it honest.",
		Tools:   []string{"apidocs", "webcrawl", "jsmine", "login", "racecheck", "authmatrix", "accesscontrol"},
	},
	{
		Slug:    "tls-transport",
		Title:   "Transport and TLS",
		Summary: "Certificate facts, SAN harvesting as recon, the deep protocol audit when it matters, and what TLS implies for the HTTP layer.",
		Tools:   []string{"tlscheck", "testssl", "webcheck", "cookieaudit"},
	},
}

// loadedPlaybooks is playbookMeta with each Body read from the embedded file.
var loadedPlaybooks []Playbook

func init() {
	for _, p := range playbookMeta {
		b, err := playbookFS.ReadFile("playbooks/" + p.Slug + ".md")
		if err != nil {
			panic(fmt.Sprintf("methodology: playbook %q has no embedded body: %v", p.Slug, err))
		}
		p.Body = string(b)
		loadedPlaybooks = append(loadedPlaybooks, p)
	}
}

// Playbooks returns every playbook, in the registry's declared order (run-loop
// first: it is the one a fresh driver should read before improvising).
func Playbooks() []Playbook {
	out := make([]Playbook, len(loadedPlaybooks))
	copy(out, loadedPlaybooks)
	return out
}

// PlaybookBySlug returns one playbook.
func PlaybookBySlug(slug string) (Playbook, bool) {
	for _, p := range loadedPlaybooks {
		if p.Slug == strings.ToLower(strings.TrimSpace(slug)) {
			return p, true
		}
	}
	return Playbook{}, false
}

// Phase is one PTES phase of the catalog with the techniques that belong to it.
type Phase struct {
	Name       string      `json:"name"`
	Rank       int         `json:"rank"` // the planner's phase weight; higher runs earlier
	Techniques []Technique `json:"techniques"`
}

// Phases groups the embedded catalog by phase, ordered by the planner's own
// phase ranking (the phases that produce findings first) and then by name, so
// the listing is deterministic.
func Phases() []Phase {
	byName := map[string][]Technique{}
	for _, t := range catalog.Techniques {
		p := t.Phase
		if p == "" {
			p = "unphased"
		}
		byName[p] = append(byName[p], t)
	}
	out := make([]Phase, 0, len(byName))
	for name, techs := range byName {
		sort.Slice(techs, func(i, j int) bool { return techs[i].ID < techs[j].ID })
		out = append(out, Phase{Name: name, Rank: phaseRank(name), Techniques: techs})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Rank != out[j].Rank {
			return out[i].Rank > out[j].Rank
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// PhaseByName returns one phase of the catalog.
func PhaseByName(name string) (Phase, bool) {
	want := strings.ToLower(strings.TrimSpace(name))
	for _, p := range Phases() {
		if p.Name == want {
			return p, true
		}
	}
	return Phase{}, false
}

// RenderPhase is the markdown view of a phase: what it is for, and every
// technique in it with the tool that performs it and why it exists. It is
// generated from the embedded catalog, so it cannot drift from what the planner
// actually recommends.
func (p Phase) RenderPhase() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Methodology phase — %s\n\n", p.Name)
	fmt.Fprintf(&b, "%s\n\n", phaseIntent(p.Name))
	fmt.Fprintf(&b, "%d technique(s) in this phase. Each line is: technique — tool — why.\n\n", len(p.Techniques))
	for _, t := range p.Techniques {
		tl := t.Tool
		if tl == "" {
			tl = "(no adapter yet — tyto_kali)"
		}
		fmt.Fprintf(&b, "- **%s** — `%s` — %s\n", t.Name, tl, t.Why)
	}
	b.WriteString("\nThese are the techniques the Go-side methodology binds to discovered assets; `tyto_state{scope:\"next\"}` returns them already bound to this run's targets and filtered to the armed arsenal.\n")
	return b.String()
}

// phaseIntent is the one-paragraph purpose of each PTES phase tyto uses.
func phaseIntent(name string) string {
	switch name {
	case "recon":
		return "Learn what exists without asking much of it: names, addresses, fingerprints, published documents. Cheap, quiet, and the input to everything after."
	case "scanning":
		return "Enumerate the reachable surface: services on hosts, content and parameters on services. This phase does not find bugs, it finds the places bugs can be."
	case "vuln-analysis":
		return "Test the enumerated surface for weakness, and refute as deliberately as you confirm. A recorded refutation is a result; silence is not."
	case "exploitation":
		return "Prove impact with the minimum action that establishes it. Highest risk tier, strictest gating: a verified authorization grant for the target, and a human in the loop for anything mutating."
	case "post-exploitation":
		return "Work from the access you proved: hold a session, enumerate what that identity can reach, and follow it to the next host only as far as the engagement authorized. Every technique here presupposes a foothold, and each one is gated twice — the engagement has to allow post-exploitation at all, and the operator approves anything that is not provably read-only."
	}
	return "Techniques in the catalog that do not declare a phase."
}
