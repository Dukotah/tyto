// Package adpath is BloodHound-class attack-path analysis, offline and
// read-only: given a COLLECTED Active Directory dataset (a URL the engagement
// already authorizes, or a local file), it builds the directed control graph
// the dataset declares and computes the SHORTEST path from an owned or
// low-privilege principal to a domain-admin-equivalent group.
//
// It is pure analysis over data that was handed to it. There is no LDAP write,
// no Kerberos exchange, no credential use and no collection from a live domain
// controller: those code paths do not exist here rather than being gated. The
// only network call is a single GET for the dataset document.
//
// A finding is emitted only when a real escalation path exists, and its evidence
// SPELLS THE PATH OUT hop by hop with the edge type on every hop, because a
// path finding with no path in it is useless to the client reading the report.
// Results are deterministic: adjacency and candidate paths are sorted, so equal
// length paths always come back in the same order.
package adpath

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/state"
)

// maxDatasetBytes bounds the document we will read, so a hostile or broken
// endpoint cannot exhaust memory.
const maxDatasetBytes = 16 << 20

// maxFindings bounds how many escalation paths one run reports, so a large
// dataset cannot flood the report with near-duplicates.
const maxFindings = 10

// defaultPaths are the dataset locations tried, in order, when the operator
// names none. They are read-only GETs against the already-authorized target.
var defaultPaths = []string{"/ad/objects.json", "/ad/objects", "/ad/dataset.json", "/bloodhound.json"}

// structuralEdges confer no control over the object they point at, so they are
// not traversable. Treating OU containment as an escalation hop is the classic
// way a path tool manufactures a path that does not exist.
var structuralEdges = map[string]bool{
	"contains": true, "gplink": true, "container": true, "haschild": true,
}

// adminGroups are the domain-admin-equivalent group names, compared against the
// principal's local part (the piece before "@"), uppercased, with "_" and " "
// normalized. Equality, not substring: substring matching would make
// "BACKUP_OPERATORS_ADMINISTRATORS_AUDIT" a target by accident.
var adminGroups = map[string]bool{
	"DOMAIN ADMINS": true, "ENTERPRISE ADMINS": true, "SCHEMA ADMINS": true,
	"ADMINISTRATORS": true, "DOMAIN-ADMINS": true, "KEY ADMINS": true,
}

// Tool is the adpath adapter.
type Tool struct{ http *http.Client }

// New returns an adpath tool with a bounded HTTP client.
func New() *Tool {
	return &Tool{http: &http.Client{Timeout: 10 * time.Second}}
}

func (t *Tool) Name() string { return "adpath" }

// Category is recon: the adapter performs no identity operation at all. It
// authenticates to nothing, uses no credential and speaks no directory
// protocol; it reads a dataset document and does graph analysis on it.
func (t *Tool) Category() action.Category { return action.CategoryRecon }

// MaxRisk is low: at most one benign GET for the dataset, then offline work.
func (t *Tool) MaxRisk() action.RiskLevel { return action.RiskLow }

// node is one principal in the dataset.
type node struct {
	Type  string `json:"type"`
	Name  string `json:"name"`
	Owned bool   `json:"owned"`
	Note  string `json:"note"`
}

// edge is one declared relationship. Direction is from -> to, i.e. "from"
// holds the stated right over "to".
type edge struct {
	From string `json:"from"`
	To   string `json:"to"`
	Kind string `json:"kind"`
}

// dataset is the BloodHound-shaped collection document.
type dataset struct {
	Lab    string `json:"_lab"`
	Domain string `json:"domain"`
	Nodes  []node `json:"nodes"`
	Edges  []edge `json:"edges"`
}

// hop is one traversed edge in a reported path.
type hop struct {
	From, To, Kind string
}

// path is a computed escalation path.
type path struct {
	Source, Target string
	Owned          bool
	Hops           []hop
}

// Execute loads the dataset, builds the graph and reports escalation paths.
func (t *Tool) Execute(ctx context.Context, a action.Action) (action.Result, error) {
	res := action.Result{ActionID: a.ID, Tool: t.Name(), StartedAt: time.Now().UTC()}

	raw, src, err := t.load(ctx, a)
	if err != nil {
		// No dataset is a statement about the INVOCATION, not about the target,
		// so it goes in the output and produces no finding.
		res.Success = true
		res.Output = fmt.Sprintf("adpath: no AD dataset to analyze (%v)", err)
		res.FinishedAt = time.Now().UTC()
		return res, nil
	}

	var ds dataset
	if err := json.Unmarshal(raw, &ds); err != nil {
		res.Success = true
		res.Output = fmt.Sprintf("adpath: %s is not a parseable AD dataset (%v)", src, err)
		res.FinishedAt = time.Now().UTC()
		return res, nil
	}

	paths, skipped := analyze(ds, a.Params)
	provenance := describeDataset(ds, src)

	for i, p := range paths {
		if i >= maxFindings {
			break
		}
		res.Findings = append(res.Findings, finding(a, i, p, ds, provenance))
	}

	res.Success = true
	res.Output = fmt.Sprintf("adpath: %s; %d node(s), %d edge(s); %d escalation path(s) to a domain-admin-equivalent group; %d source(s) skipped as already-privileged",
		src, len(ds.Nodes), len(ds.Edges), len(paths), skipped)
	res.FinishedAt = time.Now().UTC()
	return res, nil
}

// load resolves the dataset: an explicit local file, an explicit URL, an
// explicit path on the target, or the default paths on the target in order.
func (t *Tool) load(ctx context.Context, a action.Action) ([]byte, string, error) {
	if f := strings.TrimSpace(a.Params["file"]); f != "" {
		b, err := readFile(f)
		return b, f, err
	}
	if d := strings.TrimSpace(a.Params["dataset"]); d != "" {
		if strings.Contains(d, "://") {
			return t.fetch(ctx, d, a.Cookie)
		}
		b, err := readFile(d)
		return b, d, err
	}

	base := normalizeURL(a.Target)
	if base == "" {
		return nil, "", fmt.Errorf("no target and no dataset parameter")
	}
	candidates := defaultPaths
	if p := strings.TrimSpace(a.Params["path"]); p != "" {
		candidates = []string{p}
	}
	var lastErr error = fmt.Errorf("none of %v served a dataset", candidates)
	for _, p := range candidates {
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		b, u, err := t.fetch(ctx, base+p, a.Cookie)
		if err != nil {
			lastErr = err
			continue
		}
		// Only accept a document that actually looks like a collection: a
		// 200 HTML error page is not a dataset.
		var probe dataset
		if json.Unmarshal(b, &probe) != nil || len(probe.Edges) == 0 {
			lastErr = fmt.Errorf("%s served no AD edges", u)
			continue
		}
		return b, u, nil
	}
	return nil, "", lastErr
}

// readFile reads a local collection file with a size bound.
func readFile(p string) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxDatasetBytes))
}

// fetch GETs one dataset URL. It is the only network contact this tool makes.
func (t *Tool) fetch(ctx context.Context, url, cookie string) ([]byte, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, url, err
	}
	req.Header.Set("User-Agent", "tyto-adpath")
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	resp, err := t.http.Do(req)
	if err != nil {
		return nil, url, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, url, fmt.Errorf("%s returned HTTP %d", url, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxDatasetBytes))
	if err != nil {
		return nil, url, err
	}
	return b, url, nil
}

// analyze builds the control graph and returns every shortest escalation path
// (one per source principal, deterministically ordered), plus how many
// candidate sources were skipped because they are already domain admins.
func analyze(ds dataset, params map[string]string) ([]path, int) {
	types := map[string]string{}
	owned := map[string]bool{}
	for _, n := range ds.Nodes {
		if n.Name == "" {
			continue
		}
		types[n.Name] = n.Type
		if n.Owned {
			owned[n.Name] = true
		}
	}
	for _, o := range splitList(params["owned"]) {
		owned[o] = true
	}

	// Adjacency, sorted, with structural (non-control) edges dropped.
	adj := map[string][]edge{}
	for _, e := range ds.Edges {
		if e.From == "" || e.To == "" || structuralEdges[normKind(e.Kind)] {
			continue
		}
		adj[e.From] = append(adj[e.From], e)
		if _, ok := types[e.From]; !ok {
			types[e.From] = ""
		}
		if _, ok := types[e.To]; !ok {
			types[e.To] = ""
		}
	}
	for k := range adj {
		es := adj[k]
		sort.Slice(es, func(i, j int) bool {
			if es[i].To != es[j].To {
				return es[i].To < es[j].To
			}
			return es[i].Kind < es[j].Kind
		})
		adj[k] = es
	}

	// Targets: domain-admin-equivalent groups present in the graph, or the
	// operator's explicit override.
	targets := map[string]bool{}
	override := splitList(params["target_group"])
	for name, typ := range types {
		if len(override) > 0 {
			for _, o := range override {
				if strings.EqualFold(o, name) || strings.EqualFold(o, localPart(name)) {
					targets[name] = true
				}
			}
			continue
		}
		if typ != "" && !strings.EqualFold(typ, "Group") {
			continue
		}
		if adminGroups[normName(localPart(name))] {
			targets[name] = true
		}
	}
	if len(targets) == 0 {
		return nil, 0
	}

	// Membership closure over MemberOf only: a principal already inside a
	// target group is a domain admin, not an escalation path to one.
	already := map[string]bool{}
	for tgt := range targets {
		already[tgt] = true
	}
	for changed := true; changed; {
		changed = false
		for _, e := range ds.Edges {
			if normKind(e.Kind) != "memberof" {
				continue
			}
			if already[e.To] && !already[e.From] {
				already[e.From] = true
				changed = true
			}
		}
	}

	// Sources: owned principals if the dataset marks any, else every user and
	// computer principal (a path from any low-privilege account is a finding).
	var sources []string
	for name, typ := range types {
		if already[name] || targets[name] {
			continue
		}
		if len(owned) > 0 {
			if owned[name] {
				sources = append(sources, name)
			}
			continue
		}
		switch strings.ToLower(typ) {
		case "user", "computer", "":
			sources = append(sources, name)
		}
	}
	sort.Strings(sources)

	skipped := 0
	for name := range types {
		if already[name] && !targets[name] {
			skipped++
		}
	}

	var out []path
	for _, s := range sources {
		if p, ok := shortest(adj, s, targets); ok {
			p.Owned = owned[s]
			out = append(out, p)
		}
	}
	// Deterministic order: shortest first, then source, then target.
	sort.Slice(out, func(i, j int) bool {
		if len(out[i].Hops) != len(out[j].Hops) {
			return len(out[i].Hops) < len(out[j].Hops)
		}
		if out[i].Source != out[j].Source {
			return out[i].Source < out[j].Source
		}
		return out[i].Target < out[j].Target
	})
	return out, skipped
}

// shortest is a breadth-first search from src to the nearest target. Neighbours
// are already sorted, so among equal-length paths the same one always wins.
func shortest(adj map[string][]edge, src string, targets map[string]bool) (path, bool) {
	type crumb struct {
		prev string
		via  string
	}
	seen := map[string]crumb{src: {}}
	queue := []string{src}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, e := range adj[cur] {
			if _, ok := seen[e.To]; ok {
				continue
			}
			seen[e.To] = crumb{prev: cur, via: e.Kind}
			if targets[e.To] {
				// Walk the crumbs back to src and reverse.
				var hops []hop
				for at := e.To; at != src; {
					c := seen[at]
					hops = append(hops, hop{From: c.prev, To: at, Kind: c.via})
					at = c.prev
				}
				for i, j := 0, len(hops)-1; i < j; i, j = i+1, j-1 {
					hops[i], hops[j] = hops[j], hops[i]
				}
				return path{Source: src, Target: e.To, Hops: hops}, true
			}
			queue = append(queue, e.To)
		}
	}
	return path{}, false
}

// finding renders one escalation path into a submittable finding. Validated is
// true because every hop is quoted from the dataset document the tool received.
func finding(a action.Action, i int, p path, ds dataset, provenance string) state.Finding {
	var b strings.Builder
	b.WriteString(provenance)
	b.WriteString("\n")
	fmt.Fprintf(&b, "shortest path: %s -> %s (%d hop(s))\n", p.Source, p.Target, len(p.Hops))
	for n, h := range p.Hops {
		fmt.Fprintf(&b, "  hop %d: %s --[%s]--> %s\n", n+1, h.From, h.Kind, h.To)
	}
	b.WriteString("path as a chain: " + chain(p) + "\n")
	b.WriteString("computed by breadth-first search over the edges the dataset declares; no directory traffic, no credential use")

	start := p.Source
	if p.Owned {
		start += " (marked owned in the collection)"
	} else {
		start += " (not marked owned; treated as a low-privilege principal)"
	}

	return state.Finding{
		ID:       fmt.Sprintf("ADPATH-%s-%d", a.ID, i),
		Title:    fmt.Sprintf("Active Directory: %d-hop escalation path from %s to %s", len(p.Hops), p.Source, p.Target),
		Severity: state.SeverityCritical,
		Target:   a.Target,
		Param:    p.Source,
		Description: fmt.Sprintf("The collected directory dataset for %s declares a %d-hop chain of rights from %s to the domain-admin-equivalent group %s. Each hop is a right the directory itself grants, so the chain needs no exploit: an attacker holding the first principal reaches domain-admin privilege by using the permissions as designed. The path below is the shortest one in the dataset, which is the one worth fixing first.",
			domainOf(ds), len(p.Hops), start, p.Target),
		Evidence: b.String(),
		Repro:    fmt.Sprintf("1. Collect the directory dataset: curl -s %s\n2. Re-run the analysis offline: tyto exec adpath --target %s (or --param dataset=<file>)\n3. Confirm each hop against the directory ACLs by hand: %s", provenanceURL(provenance), a.Target, chain(p)),
		Impact:   fmt.Sprintf("Compromise of %s is equivalent to compromise of %s, and therefore of the whole %s domain: credential material for every account (including DCSync of the krbtgt hash), persistence, and access to every domain-joined host. The chain is %d hop(s) long, so a single phished or reused password on the first principal is enough.", p.Source, p.Target, domainOf(ds), len(p.Hops)),
		CVSS:     "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H",
		Tool:     "adpath",
		// Directly observed: every node, edge and edge type printed above was
		// read out of the dataset document this tool received.
		Validated: true,
	}
}

// chain renders the path as a single readable line.
func chain(p path) string {
	if len(p.Hops) == 0 {
		return p.Source
	}
	var parts []string
	parts = append(parts, p.Hops[0].From)
	for _, h := range p.Hops {
		parts = append(parts, fmt.Sprintf("--[%s]--> %s", h.Kind, h.To))
	}
	return strings.Join(parts, " ")
}

// describeDataset records where the dataset came from and what it says about
// itself, so a reader can re-collect exactly the same input.
func describeDataset(ds dataset, src string) string {
	s := fmt.Sprintf("dataset: %s (%d nodes, %d edges", src, len(ds.Nodes), len(ds.Edges))
	if ds.Domain != "" {
		s += ", domain " + ds.Domain
	}
	if ds.Lab != "" {
		s += ", dataset marker " + ds.Lab
	}
	return s + ")"
}

// provenanceURL pulls the source back out of the provenance line for the repro
// steps, so the two can never disagree.
func provenanceURL(provenance string) string {
	s := strings.TrimPrefix(provenance, "dataset: ")
	if i := strings.Index(s, " ("); i > 0 {
		return s[:i]
	}
	return s
}

func domainOf(ds dataset) string {
	if ds.Domain != "" {
		return ds.Domain
	}
	return "the domain"
}

// localPart is the piece of a principal name before "@".
func localPart(name string) string {
	if i := strings.Index(name, "@"); i > 0 {
		return name[:i]
	}
	return name
}

// normName uppercases and normalizes separators so "DOMAIN_ADMINS" and
// "Domain Admins" compare equal.
func normName(s string) string {
	s = strings.ToUpper(strings.TrimSpace(s))
	return strings.ReplaceAll(s, "_", " ")
}

func normKind(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// normalizeURL mirrors the other HTTP adapters: a bare host becomes http://.
func normalizeURL(target string) string {
	target = strings.TrimSpace(strings.TrimRight(target, "/"))
	if target == "" {
		return ""
	}
	if strings.Contains(target, "://") {
		return target
	}
	if strings.HasSuffix(target, ":443") || strings.HasSuffix(target, ":8443") {
		return "https://" + target
	}
	return "http://" + target
}
