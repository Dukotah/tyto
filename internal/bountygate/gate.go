// Package bountygate is the bounty-mode ceiling: which of the arsenal's tools
// may run at all under a given program profile.
//
// THE ONE HARD CEILING THE REDESIGN KEEPS. A client pentest buys the whole
// chain: foothold, priv-esc, lateral movement, loot. A bug-bounty program buys
// a MINIMUM DEMONSTRATION and nothing else. Reading one proving record is a
// report; reading the table is a breach. So bounty mode stops at proof:
//
//   - no data pull beyond a single proving record
//   - no persistence
//   - no lateral movement
//   - no chaining into anything the proof did not need
//
// That is expressed here as a deny set over the tool taxonomy rather than as
// advice, because the run it has to survive is unattended and at 3am.
//
// It stacks with the program's own published stance:
//
//	prohibited — only passive classes (nothing is sent to the target) and the
//	             unattended lane refuses to start at all (StartUnattended).
//	restricted — the light breadth classes only: exactly what the deterministic
//	             sweep in internal/hunt emits, no heavier.
//	allowed    — the full bounty arsenal, still under the proof-only ceiling.
//
// Everything here is a pure function of (program, tool name, category, risk):
// no clock, no I/O, no state. The gate is therefore fully unit-testable and its
// verdicts replay identically from the audit log.
//
// This does not replace the Scope Guard and adds no path around it. The guard
// still decides scope and authorization for every action; the gate only ever
// removes capability, never grants it.
package bountygate

import (
	"fmt"
	"sort"
	"strings"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/engagement"
)

// passiveTools send nothing to the target: public DNS, certificate transparency
// and local catalog lookups. These are the only classes available when a program
// prohibits automated scanning.
var passiveTools = map[string]bool{
	"subfinder": true,
	"dnsenum":   true,
	"emailsec":  true,
	"cvematch":  true,
	"exploitdb": true,
}

// lightTools are the breadth classes the deterministic sweep uses: liveness plus
// the payable-class battery (subdomain takeover, exposed .git, exposed secrets,
// known-CVE templates, content discovery). Kept in sync with
// internal/hunt's payableProbes by the test in this package.
var lightTools = map[string]bool{
	"httpprobe":    true,
	"subtakeover":  true,
	"dotgit":       true,
	"secretscan":   true,
	"templatescan": true,
	"webdiscover":  true,
}

// proofCeilingTools are denied in bounty mode regardless of stance: they exist
// to go PAST a minimum demonstration — pull data, hold access, move sideways, or
// brute-force an identity.
var proofCeilingTools = map[string]string{
	"metasploit":    "exploitation framework: goes past a minimum demonstration",
	"shell":         "interactive shell: persistence and lateral movement",
	"cmdexec":       "command execution: goes past a minimum demonstration",
	"sqliexploit":   "data extraction: proof stops at a single proving record",
	"sqlmapadapter": "data extraction: proof stops at a single proving record",
	"hydra":         "credential brute force: not a proof, and banned by most programs",
	"defaultcreds":  "credential spraying: not a proof, and banned by most programs",
	"kerberoast":    "post-exploitation identity attack: internal, not in a bounty scope",
	"adpath":        "lateral-movement pathing: internal, not in a bounty scope",
	"smbenum":       "internal-tier enumeration: not a bounty class",
	"ldapenum":      "internal-tier enumeration: not a bounty class",
	"oobcheck":      "out-of-band interaction: requires an attended operator",
}

// proofCeilingCategories are denied in bounty mode regardless of stance.
var proofCeilingCategories = map[action.Category]string{
	action.CategoryPostExploit: "post-exploitation is past the proof-only ceiling",
	action.CategoryDoS:         "denial of service is never a bounty class",
	action.CategoryIdentity:    "credential/identity operations are past the proof-only ceiling",
}

// classAliases maps a program's forbidden-class vocabulary onto tool names, so a
// policy that says "no brute forcing" actually removes the brute-forcers rather
// than being filed as prose.
var classAliases = map[string][]string{
	"dos":                 {"dos"},
	"denial-of-service":   {"dos"},
	"brute-force":         {"hydra", "defaultcreds", "login"},
	"bruteforce":          {"hydra", "defaultcreds", "login"},
	"credential-stuffing": {"hydra", "defaultcreds"},
	"automated-scanning":  {"nucleiscan", "niktoadapter", "nmapscan", "portscan", "netsweep", "dirfuzz", "ffufadapter", "gobuster", "wpscanadapter", "templatescan", "webdiscover"},
	"scanning":            {"nucleiscan", "niktoadapter", "nmapscan", "portscan", "netsweep"},
	"fuzzing":             {"dirfuzz", "ffufadapter", "gobuster", "webdiscover"},
	"content-discovery":   {"webdiscover", "dirfuzz", "gobuster", "ffufadapter"},
	"injection":           {"webinject", "sqliexploit", "sqlmapadapter", "ssti", "domsink"},
	"sqli":                {"sqliexploit", "sqlmapadapter"},
	"port-scanning":       {"nmapscan", "portscan", "netsweep"},
	"social-engineering":  {},
	"physical":            {},
}

// Decision is a gate verdict. Reason is always populated on a deny, because an
// unattended run's log is the only place I will ever read it.
type Decision struct {
	Allowed bool
	Reason  string
}

func allow() Decision { return Decision{Allowed: true} }
func deny(f string, a ...any) Decision {
	return Decision{Allowed: false, Reason: fmt.Sprintf(f, a...)}
}

// Gate is the bounty-mode ceiling for one program profile.
type Gate struct {
	program engagement.Program
}

// New builds a gate for a program profile.
func New(p engagement.Program) Gate { return Gate{program: p} }

// For builds a gate for an engagement. ok is false when the engagement is not in
// bounty mode, in which case no bounty ceiling applies at all (a client bought
// the chain).
func For(e *engagement.Engagement) (Gate, bool) {
	if e == nil || !e.BountyMode() || e.Program == nil {
		return Gate{}, false
	}
	return New(*e.Program), true
}

// Program returns the profile this gate enforces.
func (g Gate) Program() engagement.Program { return g.program }

// StartUnattended reports whether an unattended run may start. A program that
// prohibits automated scanning gets a refusal, not a quieter scan: the risk
// there is an account ban, and no finding is worth it.
func (g Gate) StartUnattended() error {
	if g.program.PassiveOnly() {
		return fmt.Errorf("program %q prohibits automated scanning (%s): refusing to start an unattended run; only passive classes are available and they need an operator",
			g.program.Name, g.program.PolicyURL)
	}
	return nil
}

// Tool decides whether a tool may run under this program. category and risk are
// the tool's AUTHORITATIVE values from the registry, never a model's claim.
//
// Order of checks is deliberate: stance first (the program's own published
// rule), then the proof-only ceiling (mine, non-negotiable), then the program's
// forbidden classes. Whichever denies first names the reason.
func (g Gate) Tool(name string, category action.Category, risk action.RiskLevel) Decision {
	name = strings.ToLower(strings.TrimSpace(name))

	switch {
	case g.program.PassiveOnly():
		if !passiveTools[name] {
			return deny("program prohibits automated scanning: only passive classes may run, %q is not one", name)
		}
	case g.program.LightOnly():
		if !passiveTools[name] && !lightTools[name] {
			return deny("program restricts automated scanning: only the light breadth classes may run, %q is not one", name)
		}
	}

	if why, banned := proofCeilingTools[name]; banned {
		return deny("proof-only ceiling: %s (%s)", name, why)
	}
	if why, banned := proofCeilingCategories[category]; banned {
		return deny("proof-only ceiling: %s is category %s — %s", name, category, why)
	}
	// A high-risk tool is intrusive by its own declaration (exploit attempts,
	// auth brute force). The light breadth classes are allow-listed above their
	// declared risk because they ARE the bounty arsenal and each gates itself
	// with its own corroboration; anything else high-risk is past proof.
	if risk >= action.RiskHigh && !passiveTools[name] && !lightTools[name] {
		return deny("proof-only ceiling: %s declares risk %s, which is past a minimum demonstration", name, risk)
	}

	for _, class := range g.program.ForbiddenClasses {
		if matchesClass(class, name, category) {
			return deny("program forbids class %q, which covers %q", class, name)
		}
	}
	return allow()
}

// matchesClass reports whether a program's forbidden-class string covers a tool.
// A class matches on the tool's own name, on its category name, or through the
// alias table.
func matchesClass(class, tool string, category action.Category) bool {
	class = strings.ToLower(strings.TrimSpace(class))
	if class == "" {
		return false
	}
	if class == tool || class == category.String() {
		return true
	}
	for _, t := range classAliases[class] {
		if t == tool || t == category.String() {
			return true
		}
	}
	return false
}

// Permitted filters a set of tool names through the gate, returning the allowed
// names and the denials keyed by name. meta supplies each tool's authoritative
// category and risk. Both results are deterministic (sorted).
func (g Gate) Permitted(meta map[string]ToolMeta) (allowed []string, denied map[string]string) {
	denied = map[string]string{}
	for name, m := range meta {
		d := g.Tool(name, m.Category, m.Risk)
		if d.Allowed {
			allowed = append(allowed, name)
			continue
		}
		denied[name] = d.Reason
	}
	sort.Strings(allowed)
	return allowed, denied
}

// ToolMeta is a tool's authoritative taxonomy, as the registry reports it.
type ToolMeta struct {
	Category action.Category
	Risk     action.RiskLevel
}
