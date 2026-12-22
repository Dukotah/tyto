package mcpsrv

import (
	"fmt"
	"sort"
	"strings"

	"github.com/dukotah/tyto/internal/methodology"
	"github.com/dukotah/tyto/internal/tool"
)

// Tool-RAG for the arsenal (item A2)
// ----------------------------------
// The arsenal is past fifty adapters. Dumping the whole table into the driver's
// context on every session start costs more tokens than the driver ever uses:
// it needs the three tools that fit the question it is asking right now, not an
// inventory. `tyto_find_tools{intent}` is that lookup — a deterministic,
// in-process retrieval over the knowledge tyto already owns about each tool:
//
//   - the tool NAME (adapter names are already intent words: "portscan",
//     "corscheck", "kerberoast"),
//   - its guard CATEGORY and risk ceiling (the authoritative pair, read from the
//     registry, never from a model-supplied value),
//   - every methodology TECHNIQUE that binds to it — the technique name, its
//     PTES phase, and the catalog's "why" sentence,
//   - a small table of SYNONYMS for the handful of adapters the methodology
//     catalog does not name, and for the words an operator uses that the
//     catalog's prose does not ("idor", "takeover", "spf").
//
// There is no embedding model and no network call: scoring is a scored
// token-overlap over those fields, so the same intent always returns the same
// ranking and the result is reproducible in a test. Retrieval is advisory — it
// only decides what the driver READS. Nothing here touches the Scope Guard: a
// tool surfaced by a search is still admitted, gated and audited exactly as if
// the driver had named it from memory.

// DefaultFindLimit is how many tools tyto_find_tools returns when the caller
// does not ask for a specific count. Three to five is what a driver actually
// uses per decision; eight leaves room to compare.
const DefaultFindLimit = 8

// MaxFindLimit bounds limit so a caller cannot ask for the full dump back and
// undo the point of the tool.
const MaxFindLimit = 20

// toolSynonyms adds search terms the methodology catalog does not supply: the
// four adapters with no catalog technique (dnsenum, emailsec, trivyscan, kali)
// and the operator vocabulary that the catalog's prose misses. Keys are tool
// names; a key for an unregistered tool is simply never matched.
var toolSynonyms = map[string][]string{
	"dnsenum":       {"dns", "records", "zone", "transfer", "nameserver", "mx", "txt", "cname", "enumeration"},
	"emailsec":      {"email", "spf", "dmarc", "dkim", "mail", "spoofing", "spoof", "sender", "phishing", "dns"},
	"trivyscan":     {"dependency", "dependencies", "container", "image", "sbom", "package", "cve", "filesystem", "repo"},
	"kali":          {"arbitrary", "shell", "command", "custom", "script", "distro", "anything", "install"},
	"portscan":      {"port", "ports", "tcp", "open", "service", "services", "listening"},
	"netsweep":      {"host", "hosts", "discovery", "cidr", "range", "subnet", "alive", "live", "ping", "sweep"},
	"accesscontrol": {"idor", "authz", "authorization", "broken", "access", "control", "object", "reference", "privilege"},
	// The cloud tier (item G1+G2) has no methodology catalog node, so these
	// synonyms are its ONLY retrieval terms — the same gap that left authmatrix
	// unreachable by intent for a whole wave.
	"cloudmeta": {"cloud", "metadata", "imds", "imdsv1", "imdsv2", "instance", "ssrf", "169.254.169.254", "link-local", "linklocal", "credentials", "role", "aws", "ec2", "gcp", "azure", "alibaba", "provider", "fetch", "server-side", "serverside", "token", "keys"},
	"cloudconf": {"cloud", "bucket", "buckets", "s3", "acl", "public", "allusers", "object", "store", "storage", "blob", "gcs", "iam", "policy", "policies", "wildcard", "privilege", "least", "permissions", "role", "roles", "misconfiguration", "misconfigured", "exposed", "aws", "azure", "gcp"},
	// adpath (item G5) has no methodology catalog node: it analyses a dataset
	// rather than touching an asset, so these terms are its only retrieval
	// surface. "shortest path to domain admin" is the question an operator
	// actually types, and it must land here rather than on ldapenum.
	"adpath": {"bloodhound", "path", "paths", "shortest", "attack", "graph", "escalation", "escalate", "domain", "admin", "admins", "dcsync", "acl", "dacl", "writedacl", "genericall", "membership", "privilege", "dataset", "ad", "directory"},
	// authmatrix (item G3) is now in the `authz` playbook as well, but these
	// terms stay: the playbook gives an operator a reading path and these give
	// the intent search a hit on the words an operator actually types ("can one
	// user read another tenant's object"). It landed with NEITHER — lane G built
	// it and lane A had already frozen its corpus — so it was unreachable by any
	// natural-language intent and dispatched by nothing for three waves.
	// cmd/tyto/arsenal_reachable_test.go now fails on that shape.
	// idorprobe is the object-id enumerator. It has no methodology catalog
	// technique of its own, so these terms are its only retrieval path — and an
	// operator asking about "IDOR" or "another tenant's record" must reach the
	// adapter that can actually prove it, not only the one that samples ids.
	"idorprobe": {"idor", "bola", "object", "objects", "id", "ids", "identifier", "enumerate", "enumeration", "increment", "adjacent", "sequential", "tenant", "tenants", "cross", "another", "other", "owner", "ownership", "record", "records", "invoice", "account", "customer", "horizontal", "authz", "authorization", "access", "control", "broken", "reference", "guess", "walk"},
	// authmatrix (item G3) has no methodology catalog node by design, so its
	// ONLY retrieval terms are these. Without them the cross-identity authz
	// adapter is unreachable by any natural-language intent, which is how it
	// landed: lane G built it and lane A had already frozen its corpus.
	"authmatrix":  {"authz", "authorization", "matrix", "bola", "bfla", "idor", "cross", "tenant", "tenants", "identity", "identities", "another", "user", "users", "role", "roles", "forced", "browsing", "object", "horizontal", "vertical", "session", "sessions", "replay"},
	"subtakeover": {"takeover", "dangling", "cname", "subdomain", "orphan"},
	"subfinder":   {"subdomain", "subdomains", "enumerate", "passive", "dns", "brute"},
	"secretscan":  {"secret", "secrets", "key", "keys", "token", "credential", "apikey", "leak", "leaked", "hardcoded"},
	"jsmine":      {"javascript", "js", "bundle", "source", "endpoint", "endpoints", "mine"},
	// Client-side (item G8). domsink is the only route to a DOM XSS whose source
	// is the URL fragment, and "xss" alone must not land only on webinject: a
	// reflected-XSS probe cannot see a sink the server never receives.
	"domsink":   {"dom", "dom-based", "client-side", "client", "xss", "sink", "sinks", "innerhtml", "eval", "document.write", "fragment", "hash", "postmessage", "sri", "subresource", "integrity", "static", "analysis"},
	"sourcemap": {"sourcemap", "source-map", "sourcemappingurl", "map", "sources", "sourcescontent", "disclosure", "disclosed", "original", "unminified", "minified", "bundle", "webpack", "vite"},
	// Internal-topology disclosure. "status endpoint" and "info endpoint" must
	// NOT land only on webdiscover: webdiscover can tell an operator the path
	// answers and nothing about what it answered with, so an operator asking
	// "what is this status page leaking" has to reach the adapter that reads the
	// body. The infrastructure vocabulary is here too, because the question is
	// usually typed as the thing being leaked ("internal hosts", "private IPs")
	// rather than as the endpoint that leaks it.
	"infoleak":     {"info", "status", "health", "healthz", "readyz", "livez", "actuator", "metrics", "debug", "vars", "endpoint", "disclosure", "disclosed", "leak", "leaks", "leaking", "leaked", "topology", "internal", "infrastructure", "private", "rfc1918", "address", "addresses", "ip", "ips", "hostname", "hostnames", "host", "hosts", "peer", "peers", "inventory", "tier", "tiers", "environment", "cluster", "nodes", "backend", "backends", "upstream", "verbose", "chatty", "unauthenticated", "anonymous"},
	"spacrawl":     {"spa", "javascript", "headless", "browser", "rendered", "react", "angular", "vue", "crawl", "dynamic"},
	"jwtcheck":     {"jwt", "json", "web", "token", "alg", "none", "signature", "forge", "forged", "claim"},
	"oidccheck":    {"oidc", "oauth", "openid", "connect", "discovery", "well-known", "issuer", "jwks", "pkce", "state", "implicit", "authorize", "id_token", "idtoken", "token", "alg", "none", "unsigned", "sso", "federation", "audience"},
	"oobcheck":     {"blind", "oob", "out-of-band", "outofband", "callback", "collaborator", "ssrf", "interactsh", "dns", "exfil"},
	"wafdetect":    {"waf", "firewall", "cdn", "cloudflare", "blocking", "fingerprint"},
	"dotgit":       {"git", ".git", "repository", "repo", "exposed", "vcs", "source"},
	"ssti":         {"ssti", "template", "jinja", "twig", "freemarker", "server-side", "expression"},
	"sqlmap":       {"sql", "sqli", "injection", "database", "dump", "union", "boolean", "blind"},
	"sqliexploit":  {"sql", "sqli", "injection", "exploit", "extract", "database", "dump"},
	"webinject":    {"xss", "injection", "reflected", "payload", "parameter", "inject", "cross-site", "scripting"},
	"racecheck":    {"race", "races", "condition", "toctou", "concurrency", "concurrent", "parallel", "double", "spend", "double-spend", "coupon", "voucher", "promo", "redeem", "redemption", "single-use", "atomic", "atomicity", "logic", "business", "limit", "twice"},
	"corscheck":    {"cors", "origin", "cross-origin", "acao", "preflight", "misconfiguration", "misconfigured"},
	"redircheck":   {"redirect", "open", "location", "forward", "unvalidated"},
	"hostheader":   {"host", "header", "cache", "poisoning", "reset", "absolute"},
	"httpmethods":  {"methods", "verb", "verbs", "options", "put", "delete", "trace", "tampering"},
	"cookieaudit":  {"cookie", "cookies", "samesite", "httponly", "secure", "session", "flags"},
	"tlscheck":     {"tls", "ssl", "certificate", "cert", "cipher", "ciphers", "expiry", "handshake", "https", "strength"},
	"testssl":      {"tls", "ssl", "cipher", "ciphers", "protocol", "certificate", "deep", "audit"},
	"webdiscover":  {"content", "discovery", "hidden", "directory", "directories", "file", "files", "path", "paths", "wordlist", "admin", "backup"},
	"dirfuzz":      {"directory", "directories", "fuzz", "fuzzing", "brute", "bruteforce", "hidden", "wordlist", "path", "paths"},
	"ffuf":         {"fuzz", "fuzzing", "wordlist", "directory", "parameter", "vhost", "fast"},
	"gobuster":     {"directory", "directories", "brute", "wordlist", "dns", "vhost"},
	"smbenum":      {"smb", "share", "shares", "windows", "netbios", "cifs", "null", "session"},
	"ldapenum":     {"ldap", "active", "directory", "ad", "domain", "user", "users", "group", "groups", "bind"},
	"kerberoast":   {"kerberos", "kerberoast", "roast", "spn", "ticket", "tgs", "hash", "service", "account", "accounts"},
	"defaultcreds": {"default", "credential", "credentials", "password", "passwords", "vendor", "factory"},
	"hydra":        {"brute", "bruteforce", "password", "login", "credential", "spray", "guess"},
	"login":        {"login", "authenticate", "session", "signin", "form", "credential"},
	"cmdexec":      {"command", "injection", "rce", "execution", "shell", "os"},
	"shellsession": {"shell", "session", "interactive", "ssh", "persistent", "post", "exploitation",
		"foothold", "lateral", "pivot", "sudo", "enumerate", "privilege", "escalation", "cd", "environment"},
	"postenum": {"post", "exploitation", "foothold", "enumerate", "enumeration", "local", "recon",
		"users", "services", "credentials", "creds", "neighbours", "neighbors", "lateral", "target",
		"playbook", "privilege", "sudo", "listeners", "passwd"},
	"privesc": {"privilege", "escalation", "privesc", "priv", "esc", "root", "post", "exploitation",
		"foothold", "sudo", "nopasswd", "suid", "setuid", "setgid", "capability", "capabilities",
		"writable", "service", "unit", "token", "docker", "socket", "escalate", "playbook"},
	"cvematch":     {"cve", "known", "vulnerability", "version", "nvd", "advisory", "match"},
	"exploitdb":    {"exploit", "exploitdb", "searchsploit", "public", "poc", "known"},
	"metasploit":   {"metasploit", "msf", "module", "exploit", "payload"},
	"nucleiscan":   {"nuclei", "template", "templates", "signature", "known", "cve", "broad"},
	"nmapscan":     {"nmap", "port", "ports", "version", "script", "nse", "scan"},
	"nikto":        {"nikto", "web", "server", "misconfiguration", "legacy", "scan"},
	"whatweb":      {"fingerprint", "technology", "stack", "cms", "identify", "whatweb"},
	"wpscan":       {"wordpress", "wp", "plugin", "plugins", "theme", "themes", "cms"},
	"graphqlcheck": {"graphql", "introspection", "schema", "query", "mutation", "apollo"},
	"apidocs":      {"openapi", "swagger", "api", "docs", "specification", "spec", "endpoints"},
	"httpprobe":    {"http", "probe", "fingerprint", "title", "status", "server", "header", "headers"},
	"webcheck":     {"header", "headers", "hardening", "csp", "hsts", "security", "disclosure", "missing"},
	"webcrawl":     {"crawl", "crawler", "spider", "link", "links", "form", "forms", "parameter", "parameters"},
	"sshcheck":     {"ssh", "openssh", "auth", "authentication", "key", "banner", "version"},
	"ftpcheck":     {"ftp", "anonymous", "upload", "listing", "banner"},
	"templatescan": {"template", "scan", "signature", "fingerprint"},
	// G4's two adapters have no methodology catalog node, so these synonyms are
	// their ONLY retrieval terms. An operator asks for this surface by the
	// vocabulary of the thing ("kubernetes", "cluster", "pod", "privileged",
	// "registry", "image layer"), never by the adapter's name.
	"k8sposture": {"kubernetes", "k8s", "cluster", "apiserver", "kubelet", "pod", "pods",
		"podlist", "namespace", "namespaces", "rbac", "anonymous", "unauthenticated",
		"privileged", "hostpath", "hostpid", "hostnetwork", "escape", "container",
		"serviceaccount", "orchestration", "workload", "workloads", "posture", "kubeconfig"},
	"registryscan": {"registry", "registries", "docker", "oci", "image", "images", "layer",
		"layers", "blob", "blobs", "manifest", "manifests", "catalog", "tag", "tags",
		"repository", "repositories", "pull", "anonymous", "unauthenticated", "container",
		"supply", "chain", "secret", "secrets", "credential", "baked", "dockerfile"},
}

// findStopwords are intent words that carry no retrieval signal. Dropping them
// keeps "test for open redirect on the login page" from scoring every tool whose
// "why" sentence happens to contain "the" or "for".
var findStopwords = map[string]bool{
	"a": true, "an": true, "and": true, "any": true, "are": true, "as": true, "at": true,
	"be": true, "by": true, "can": true, "check": true, "do": true, "does": true, "find": true,
	"for": true, "from": true, "get": true, "has": true, "have": true, "how": true, "i": true,
	"if": true, "in": true, "into": true, "is": true, "it": true, "its": true, "look": true,
	"me": true, "my": true, "of": true, "on": true, "or": true, "out": true, "run": true,
	"should": true, "so": true, "target": true, "test": true, "that": true, "the": true,
	"their": true, "them": true, "then": true, "there": true, "this": true, "to": true,
	"try": true, "up": true, "use": true, "want": true, "was": true, "we": true, "what": true,
	"when": true, "where": true, "which": true, "whether": true, "will": true, "with": true,
	"would": true, "you": true, "your": true,
}

// field weights. A term that hits the tool's own name is near-certain intent;
// a term that only appears in a catalog "why" sentence is a weak hint. Each
// term scores the BEST field it matches, never the sum of all of them, so a
// tool with many catalog techniques cannot win on corpus size alone.
const (
	wName      = 6.0
	wSynonym   = 5.0
	wTechnique = 3.0
	wCategory  = 2.0
	wWhy       = 1.5
	wPhase     = 1.0
)

// toolDoc is the retrievable knowledge about one armed tool.
type toolDoc struct {
	Name     string
	Category string
	Risk     string
	Gated    bool
	Phases   []string
	Why      string // the shortest catalog "why" for this tool, as the blurb

	nameTerms  map[string]bool
	synTerms   map[string]bool
	techTerms  map[string]bool
	catTerms   map[string]bool
	whyTerms   map[string]bool
	phaseTerms map[string]bool
	bestPhase  int
}

// ToolMatch is one ranked retrieval hit.
type ToolMatch struct {
	Name     string   `json:"name"`
	Category string   `json:"category"`
	Risk     string   `json:"risk"`
	Gated    bool     `json:"approval_gated,omitempty"`
	Phases   []string `json:"phases,omitempty"`
	Why      string   `json:"why,omitempty"`
	Score    float64  `json:"score"`
}

// findTerms tokenizes free text into scoreable terms: lowercased, punctuation
// split, stopwords dropped, a trailing plural "s" folded away so "ports"
// matches "port".
func findTerms(s string) []string {
	raw := strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9') && r != '-' && r != '.' && r != '_'
	})
	out := make([]string, 0, len(raw))
	seen := map[string]bool{}
	for _, t := range raw {
		t = strings.Trim(t, "-._")
		if t == "" || findStopwords[t] {
			continue
		}
		for _, v := range []string{t, singular(t)} {
			if v != "" && !findStopwords[v] && !seen[v] {
				seen[v] = true
				out = append(out, v)
			}
		}
	}
	return out
}

// singular folds a simple English plural. It is deliberately crude: retrieval
// only needs "shares" and "share" to land on the same term.
func singular(t string) string {
	switch {
	case strings.HasSuffix(t, "ies") && len(t) > 4:
		return t[:len(t)-3] + "y"
	case strings.HasSuffix(t, "ses") && len(t) > 4:
		return t[:len(t)-2]
	case strings.HasSuffix(t, "s") && !strings.HasSuffix(t, "ss") && len(t) > 3:
		return t[:len(t)-1]
	}
	return t
}

func termSet(parts ...string) map[string]bool {
	m := map[string]bool{}
	for _, p := range parts {
		for _, t := range findTerms(p) {
			m[t] = true
		}
	}
	return m
}

// buildToolDocs assembles the retrieval corpus from the registry (authoritative
// category + risk) and the methodology catalog (phase, technique name, why).
func buildToolDocs(reg *tool.Registry) []toolDoc {
	byTool := map[string][]methodology.Technique{}
	for _, t := range methodology.All() {
		if t.Tool != "" {
			byTool[t.Tool] = append(byTool[t.Tool], t)
		}
	}
	names := reg.Names()
	docs := make([]toolDoc, 0, len(names))
	for _, n := range names {
		t, ok := reg.Get(n)
		if !ok {
			continue
		}
		d := toolDoc{
			Name:     n,
			Category: t.Category().String(),
			Risk:     t.MaxRisk().String(),
		}
		if ag, ok := t.(tool.ApprovalGater); ok && ag.NeedsApproval(map[string]string{"command": "x"}) {
			d.Gated = true
		}
		phases := map[string]bool{}
		var techNames, whys []string
		for _, tech := range byTool[n] {
			if tech.Phase != "" && !phases[tech.Phase] {
				phases[tech.Phase] = true
				d.Phases = append(d.Phases, tech.Phase)
			}
			techNames = append(techNames, tech.Name)
			whys = append(whys, tech.Why)
			if d.Why == "" || len(tech.Why) < len(d.Why) {
				d.Why = tech.Why
			}
			if r := phaseWeight(tech.Phase); r > d.bestPhase {
				d.bestPhase = r
			}
		}
		sort.Strings(d.Phases)
		d.nameTerms = termSet(n, splitName(n))
		d.synTerms = termSet(strings.Join(toolSynonyms[n], " "))
		d.techTerms = termSet(strings.Join(techNames, " "))
		d.catTerms = termSet(d.Category)
		d.whyTerms = termSet(strings.Join(whys, " "))
		d.phaseTerms = termSet(strings.Join(d.Phases, " "))
		docs = append(docs, d)
	}
	return docs
}

// phaseWeight mirrors the methodology's phase ranking as a tie-break only: when
// two tools score the same on the intent, the one that finds bugs sorts first.
func phaseWeight(phase string) int {
	switch phase {
	case "exploitation":
		return 4
	case "vuln-analysis":
		return 3
	case "scanning":
		return 2
	case "recon":
		return 1
	}
	return 0
}

// splitName breaks a concatenated adapter name into the words an operator would
// type: "corscheck" -> "cors check", "sqliexploit" -> "sqli exploit". Only the
// suffixes tyto's own naming convention uses are split; anything else is left
// whole (the full name is always a term in its own right).
var nameParts = []string{
	"scan", "check", "enum", "probe", "crawl", "discover", "sweep", "fuzz",
	"exploit", "detect", "mine", "audit", "match", "takeover", "roast",
	"methods", "header", "docs", "creds", "sec",
}

func splitName(n string) string {
	out := []string{n}
	low := strings.ToLower(n)
	for _, p := range nameParts {
		if idx := strings.Index(low, p); idx > 0 {
			out = append(out, low[:idx], p)
		} else if strings.HasPrefix(low, p) && len(low) > len(p) {
			out = append(out, p, low[len(p):])
		}
	}
	return strings.Join(out, " ")
}

// score is the retrieval score of this doc for a tokenized intent: for each
// intent term, the best-matching field's weight.
func (d toolDoc) score(terms []string) float64 {
	var total float64
	for _, q := range terms {
		switch {
		case d.nameTerms[q] || strings.Contains(d.Name, q) && len(q) >= 3:
			total += wName
		case d.synTerms[q]:
			total += wSynonym
		case d.techTerms[q]:
			total += wTechnique
		case d.catTerms[q]:
			total += wCategory
		case d.whyTerms[q]:
			total += wWhy
		case d.phaseTerms[q]:
			total += wPhase
		}
	}
	return total
}

// FindTools ranks the armed arsenal against an intent and returns the top
// matches. A zero or negative limit means DefaultFindLimit; limit is clamped to
// MaxFindLimit. Tools that match nothing are omitted entirely — an empty result
// is an honest "nothing in the arsenal covers this", which is the signal that
// sends the driver to tyto_kali.
func FindTools(reg *tool.Registry, intent string, limit int) []ToolMatch {
	if limit <= 0 {
		limit = DefaultFindLimit
	}
	if limit > MaxFindLimit {
		limit = MaxFindLimit
	}
	terms := findTerms(intent)
	docs := buildToolDocs(reg)
	out := make([]ToolMatch, 0, len(docs))
	for _, d := range docs {
		sc := d.score(terms)
		if sc <= 0 {
			continue
		}
		out = append(out, ToolMatch{
			Name: d.Name, Category: d.Category, Risk: d.Risk, Gated: d.Gated,
			Phases: d.Phases, Why: d.Why, Score: sc,
		})
	}
	bestPhase := map[string]int{}
	for _, d := range docs {
		bestPhase[d.Name] = d.bestPhase
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		if bi, bj := bestPhase[out[i].Name], bestPhase[out[j].Name]; bi != bj {
			return bi > bj
		}
		return out[i].Name < out[j].Name
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

// findToolsText renders the retrieval result for the driver.
func (s *Server) findToolsText(intent string, limit int) (string, bool) {
	if strings.TrimSpace(intent) == "" {
		return "tyto_find_tools needs an `intent`: describe what you want to do, e.g. \"test for sql injection in a login form\". For the whole inventory use tyto_list_tools.", true
	}
	matches := FindTools(s.reg, intent, limit)
	var b strings.Builder
	if len(matches) == 0 {
		fmt.Fprintf(&b, "No armed tool matches %q.\nTry different words, tyto_list_tools for the full inventory, or tyto_kali to run an arbitrary Kali command for this.\n", intent)
		return b.String(), false
	}
	fmt.Fprintf(&b, "%d tool(s) for %q (best first):\n\n", len(matches), intent)
	for _, m := range matches {
		gate := ""
		if m.Gated {
			gate = " [approval-gated for mutating use]"
		}
		fmt.Fprintf(&b, "  %s — %s, risk %s%s\n", m.Name, m.Category, m.Risk, gate)
		if m.Why != "" {
			fmt.Fprintf(&b, "      %s\n", m.Why)
		}
		if len(m.Phases) > 0 {
			fmt.Fprintf(&b, "      phase: %s\n", strings.Join(m.Phases, ", "))
		}
	}
	b.WriteString("\nRun one with tyto_execute {tool, target, params}. Scope, risk, category and approval are re-checked on execution exactly as always.\n")
	return b.String(), false
}
