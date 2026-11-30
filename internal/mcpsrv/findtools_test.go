package mcpsrv

import (
	"bytes"
	"context"
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/audit"
	"github.com/dukotah/tyto/internal/guard"
	"github.com/dukotah/tyto/internal/tool"
)

// ---- A2 fixtures ----------------------------------------------------------

// arsenalSpec is the armed arsenal as cmd/tyto/wiring.go registers it: the real
// tool names with the real guard category and risk ceiling each adapter
// declares. The retrieval corpus under test is built from these names plus the
// real embedded methodology catalog, so ranking is exercised against the
// production vocabulary without this package importing fifty adapters.
// `shell` is absent on purpose — wiring.go deliberately never registers it.
var arsenalSpec = []struct {
	name string
	cat  action.Category
	risk action.RiskLevel
}{
	{"accesscontrol", action.CategoryScan, action.RiskMedium},
	{"apidocs", action.CategoryScan, action.RiskLow},
	{"cmdexec", action.CategoryExploit, action.RiskHigh},
	{"cookieaudit", action.CategoryScan, action.RiskLow},
	{"corscheck", action.CategoryScan, action.RiskLow},
	{"cvematch", action.CategoryScan, action.RiskLow},
	{"defaultcreds", action.CategoryIdentity, action.RiskHigh},
	{"dirfuzz", action.CategoryScan, action.RiskLow},
	{"dnsenum", action.CategoryRecon, action.RiskPassive},
	{"dotgit", action.CategoryScan, action.RiskLow},
	{"emailsec", action.CategoryRecon, action.RiskPassive},
	{"exploitdb", action.CategoryRecon, action.RiskPassive},
	{"ffuf", action.CategoryScan, action.RiskLow},
	{"ftpcheck", action.CategoryScan, action.RiskLow},
	{"gobuster", action.CategoryScan, action.RiskLow},
	{"graphqlcheck", action.CategoryScan, action.RiskLow},
	{"hostheader", action.CategoryScan, action.RiskLow},
	{"httpmethods", action.CategoryScan, action.RiskLow},
	{"httpprobe", action.CategoryRecon, action.RiskLow},
	{"hydra", action.CategoryIdentity, action.RiskHigh},
	{"jsmine", action.CategoryRecon, action.RiskLow},
	{"jwtcheck", action.CategoryScan, action.RiskLow},
	{"kali", action.CategoryRecon, action.RiskLow},
	{"kerberoast", action.CategoryIdentity, action.RiskMedium},
	{"ldapenum", action.CategoryIdentity, action.RiskMedium},
	{"login", action.CategoryIdentity, action.RiskMedium},
	{"metasploit", action.CategoryExploit, action.RiskHigh},
	{"netsweep", action.CategoryRecon, action.RiskLow},
	{"nikto", action.CategoryScan, action.RiskMedium},
	{"nmapscan", action.CategoryScan, action.RiskLow},
	{"nucleiscan", action.CategoryScan, action.RiskMedium},
	{"oobcheck", action.CategoryScan, action.RiskMedium},
	{"portscan", action.CategoryScan, action.RiskMedium},
	{"redircheck", action.CategoryScan, action.RiskLow},
	{"secretscan", action.CategoryScan, action.RiskLow},
	{"smbenum", action.CategoryIdentity, action.RiskMedium},
	{"spacrawl", action.CategoryRecon, action.RiskLow},
	{"sqliexploit", action.CategoryExploit, action.RiskHigh},
	{"sqlmap", action.CategoryExploit, action.RiskHigh},
	{"sshcheck", action.CategoryScan, action.RiskLow},
	{"ssti", action.CategoryScan, action.RiskMedium},
	{"subfinder", action.CategoryRecon, action.RiskPassive},
	{"subtakeover", action.CategoryScan, action.RiskLow},
	{"templatescan", action.CategoryScan, action.RiskLow},
	{"testssl", action.CategoryScan, action.RiskLow},
	{"tlscheck", action.CategoryScan, action.RiskLow},
	{"trivyscan", action.CategoryScan, action.RiskLow},
	{"wafdetect", action.CategoryRecon, action.RiskLow},
	{"webcheck", action.CategoryScan, action.RiskLow},
	{"webcrawl", action.CategoryRecon, action.RiskLow},
	{"webdiscover", action.CategoryScan, action.RiskLow},
	{"webinject", action.CategoryScan, action.RiskMedium},
	{"whatweb", action.CategoryRecon, action.RiskPassive},
	{"wpscan", action.CategoryScan, action.RiskLow},
}

// arsenalRegistry builds a registry over the whole arsenalSpec.
func arsenalRegistry(t *testing.T) *tool.Registry {
	t.Helper()
	reg := tool.NewRegistry()
	for _, s := range arsenalSpec {
		ft := fakeTool{name: s.name, cat: s.cat, risk: s.risk}
		if s.name == "kali" {
			reg.MustRegister(&gatedTool{fakeTool: ft})
			continue
		}
		f := ft
		reg.MustRegister(&f)
	}
	return reg
}

// arsenalServer is a Server over the full arsenal, for the view tests.
func arsenalServer(t *testing.T) *Server {
	t.Helper()
	reg := arsenalRegistry(t)
	snap := map[string]guard.ToolMeta{}
	for _, tl := range reg.All() {
		snap[tl.Name()] = guard.ToolMeta{Category: tl.Category(), MaxRisk: tl.MaxRisk()}
	}
	eng := testEngagement()
	var sink bytes.Buffer
	return New(eng, reg, guard.New(eng, snap, nil), audit.NewLog(&sink))
}

// ---- A2: ten-plus fixture intents each land the right tool in the top 3 ----

func TestFindToolsFixtureIntents(t *testing.T) {
	reg := arsenalRegistry(t)
	cases := []struct {
		intent string
		want   string
	}{
		{"scan for open tcp ports on a host", "portscan"},
		{"enumerate the subdomains of the root domain", "subfinder"},
		{"check the tls certificate and cipher strength", "tlscheck"},
		{"test for server-side template injection", "ssti"},
		{"look for leaked api keys and hardcoded secrets", "secretscan"},
		{"crawl a javascript single page app with a headless browser", "spacrawl"},
		{"is there a cors misconfiguration on this origin", "corscheck"},
		{"can the jwt signature be forged with alg none", "jwtcheck"},
		{"enumerate smb shares on a windows host", "smbenum"},
		{"find kerberos service accounts to roast for hashes", "kerberoast"},
		{"check the dns records for spf and dmarc email spoofing protection", "emailsec"},
		{"detect whether a web application firewall is in front of the site", "wafdetect"},
		{"is a .git repository exposed on the web root", "dotgit"},
		{"blind ssrf that needs an out of band callback", "oobcheck"},
		{"dump a database through sql injection", "sqlmap"},
		{"is graphql introspection enabled", "graphqlcheck"},
	}
	if len(cases) < 10 {
		t.Fatalf("A2 requires at least 10 fixture intents, have %d", len(cases))
	}
	for _, c := range cases {
		got := FindTools(reg, c.intent, 0)
		top := make([]string, 0, 3)
		for i := 0; i < len(got) && i < 3; i++ {
			top = append(top, got[i].Name)
		}
		found := false
		for _, n := range top {
			if n == c.want {
				found = true
			}
		}
		if !found {
			t.Errorf("intent %q: want %q in top 3, got %v (full: %v)", c.intent, c.want, top, names(got))
		}
	}
}

func names(ms []ToolMatch) []string {
	out := make([]string, 0, len(ms))
	for _, m := range ms {
		out = append(out, fmt.Sprintf("%s=%.1f", m.Name, m.Score))
	}
	return out
}

// Totality: every tool the registry arms must be reachable by searching for its
// own name. The set is DERIVED from the registry, so a tool added later is
// covered automatically instead of being silently unsearchable.
func TestFindToolsEveryArmedToolIsRetrievable(t *testing.T) {
	reg := arsenalRegistry(t)
	for _, n := range reg.Names() {
		got := FindTools(reg, n, 3)
		if len(got) == 0 || got[0].Name != n {
			t.Errorf("searching for %q did not rank it first: %v", n, names(got))
		}
	}
}

func TestFindToolsLimits(t *testing.T) {
	reg := arsenalRegistry(t)
	if got := FindTools(reg, "scan", 0); len(got) > DefaultFindLimit {
		t.Errorf("default limit: got %d results, want <= %d", len(got), DefaultFindLimit)
	}
	if got := FindTools(reg, "scan", 1000); len(got) > MaxFindLimit {
		t.Errorf("limit clamp: got %d results, want <= %d", len(got), MaxFindLimit)
	}
	if got := FindTools(reg, "scan", 2); len(got) != 2 {
		t.Errorf("explicit limit 2: got %d results", len(got))
	}
}

// A miss must be an honest empty result that points at tyto_kali, not a dump of
// the arsenal.
func TestFindToolsNoMatchIsHonest(t *testing.T) {
	srv := arsenalServer(t)
	out, isErr := srv.findToolsText("zzzqqq flibbertigibbet", 0)
	if isErr {
		t.Fatalf("a miss is not an error: %q", out)
	}
	if !strings.Contains(out, "No armed tool matches") || !strings.Contains(out, "tyto_kali") {
		t.Errorf("miss reply should say no match and point at tyto_kali, got:\n%s", out)
	}
	for _, n := range []string{"kerberoast", "portscan", "sqlmap"} {
		if strings.Contains(out, n) {
			t.Errorf("a miss must not dump the arsenal, found %q in:\n%s", n, out)
		}
	}
}

func TestFindToolsEmptyIntentIsAnError(t *testing.T) {
	srv := arsenalServer(t)
	if _, isErr := srv.findToolsText("  ", 0); !isErr {
		t.Error("an empty intent should be an error telling the caller what to pass")
	}
}

// The guard is untouched by retrieval: a tool found by search is still admitted,
// gated and denied exactly as before. Searching for a forbidden-category tool
// surfaces it (that is information, not permission) but executing it still dies
// on the category rule.
func TestFindToolsDoesNotWidenTheGuard(t *testing.T) {
	srv := arsenalServer(t)
	got := FindTools(srv.reg, "remote command execution for a shell", 5)
	if len(got) == 0 {
		t.Fatal("expected a match for command execution")
	}
	out, isErr := srv.Call(context.Background(), "tyto_execute", map[string]any{
		"tool": "cmdexec", "target": "127.0.0.1", "rationale": "A2 guard check",
	})
	if !isErr || !strings.Contains(strings.ToLower(out), "deny") {
		t.Errorf("a retrieved exploit tool must still be denied by the category rule, got isErr=%v:\n%s", isErr, out)
	}
}

// ---- A2: the index must be far cheaper than the old full dump --------------

// estimateTokens is the standard four-characters-per-token approximation. It is
// a ratio measure here — both sides of the comparison use the same estimator —
// so the exact tokenizer does not matter.
func estimateTokens(s string) int { return (len(s) + 3) / 4 }

// collapse squeezes runs of whitespace so the comparison cannot be won by the
// old format's column padding alone.
func collapse(s string) string { return strings.Join(strings.Fields(s), " ") }

// legacyListToolsText reproduces the pre-A2 tyto_list_tools rendering (one
// padded line per tool, plus the footer) as the measurement baseline.
func legacyListToolsText(srv *Server) string {
	names := srv.reg.Names()
	sort.Strings(names)
	var b strings.Builder
	fmt.Fprintf(&b, "%d tools armed (name — category — risk ceiling):\n\n", len(names))
	for _, n := range names {
		tl, ok := srv.reg.Get(n)
		if !ok {
			continue
		}
		gate := ""
		if ag, ok := tl.(tool.ApprovalGater); ok && ag.NeedsApproval(map[string]string{"command": "x"}) {
			gate = "  [approval-gated for mutating use]"
		}
		fmt.Fprintf(&b, "  %-14s %-10s %s%s\n", n, tl.Category(), tl.MaxRisk(), gate)
	}
	b.WriteString("\nRun one with tyto_execute {tool, target, params}. For anything not listed, use tyto_kali to run an arbitrary Kali command.\n")
	return b.String()
}

func TestListToolsIndexCutsTokens(t *testing.T) {
	srv := arsenalServer(t)
	before := legacyListToolsText(srv)
	after := srv.listToolsText("")

	bt, at := estimateTokens(before), estimateTokens(after)
	bc, ac := estimateTokens(collapse(before)), estimateTokens(collapse(after))
	dropRaw := 100 * float64(bt-at) / float64(bt)
	dropCollapsed := 100 * float64(bc-ac) / float64(bc)
	t.Logf("tyto_list_tools over %d armed tools: %d -> %d est. tokens (%.1f%% drop); whitespace-collapsed %d -> %d (%.1f%% drop)",
		len(srv.reg.Names()), bt, at, dropRaw, bc, ac, dropCollapsed)
	if dropRaw <= 60 {
		t.Errorf("A2 requires >60%% token drop, got %.1f%% (%d -> %d)", dropRaw, bt, at)
	}
	if dropCollapsed <= 60 {
		t.Errorf("A2 requires >60%% token drop with padding removed too, got %.1f%% (%d -> %d)", dropCollapsed, bc, ac)
	}
}

// The index hides nothing: every armed tool is still reachable through
// tyto_list_tools{category}, and the category set is derived from the registry.
func TestListToolsCategoryExpansionCoversEveryTool(t *testing.T) {
	srv := arsenalServer(t)
	cats := map[string]bool{}
	for _, n := range srv.reg.Names() {
		tl, _ := srv.reg.Get(n)
		cats[tl.Category().String()] = true
	}
	seen := map[string]bool{}
	for c := range cats {
		out := srv.listToolsText(c)
		for _, n := range srv.reg.Names() {
			tl, _ := srv.reg.Get(n)
			if tl.Category().String() != c {
				continue
			}
			if !strings.Contains(out, n) {
				t.Errorf("tool %q missing from tyto_list_tools{category:%q}:\n%s", n, c, out)
				continue
			}
			seen[n] = true
		}
	}
	if len(seen) != len(srv.reg.Names()) {
		t.Errorf("category expansion covered %d of %d armed tools", len(seen), len(srv.reg.Names()))
	}
	if out := srv.listToolsText("no-such-category"); !strings.Contains(out, "Categories:") {
		t.Errorf("an unknown category should list the real ones, got:\n%s", out)
	}
}

func TestListToolsIndexNamesEveryCategory(t *testing.T) {
	srv := arsenalServer(t)
	out := srv.listToolsText("")
	for _, n := range srv.reg.Names() {
		tl, _ := srv.reg.Get(n)
		if c := tl.Category().String(); !strings.Contains(out, c) {
			t.Errorf("index omits category %q:\n%s", c, out)
		}
	}
	if !strings.Contains(out, "tyto_find_tools") {
		t.Error("the index must point at tyto_find_tools")
	}
}
