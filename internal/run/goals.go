package run

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/dukotah/tyto/internal/state"
)

// Goals (item B2)
// --------------
// An engagement's `objectives:` were decoration: a list of sentences in the YAML
// that the report printed back and nothing ever checked. "Assess the API" could
// be the stated objective of a run that never found an endpoint, and no part of
// tyto would notice or say so.
//
// A GoalTree makes an objective a tracked thing. Each objective becomes a root
// with deterministic sub-goals, and each sub-goal carries a SIGNAL: a condition
// over the run's own state that says whether it was actually exercised. Nothing
// here is a model judgement and nothing is self-reported by a tool — a sub-goal
// is met because an asset of the right kind exists, or because a coverage anchor
// proves the check ran, or because a finding came from it.
//
// Goals do not gate anything. They cannot allow, deny or require approval for an
// action; the planner is not steered by them in this change. They are
// measurement: "what did we say we were doing, and how much of it did we do?"

// GoalStatus is where one goal stands.
type GoalStatus string

const (
	// GoalPending — not exercised yet.
	GoalPending GoalStatus = "pending"
	// GoalActive — partially exercised (some descendants met, not all).
	GoalActive GoalStatus = "active"
	// GoalMet — its signal is satisfied (leaf), or every child is met (branch).
	GoalMet GoalStatus = "met"
	// GoalBlocked — cannot progress (out of scope, denied, no such surface).
	// Only ever set explicitly by a caller; nothing infers it.
	GoalBlocked GoalStatus = "blocked"
	// GoalManual — a goal only a human can close (e.g. "write the report").
	GoalManual GoalStatus = "manual"
)

// AllGoalStatuses is the closed set, in reporting order.
func AllGoalStatuses() []GoalStatus {
	return []GoalStatus{GoalPending, GoalActive, GoalMet, GoalBlocked, GoalManual}
}

// SignalKind names how a sub-goal's completion is detected from run state.
type SignalKind string

const (
	// SignalNone — no automatic detection (a branch, or a human-closed goal).
	SignalNone SignalKind = ""
	// SignalAssetType — an asset of one of the named types exists.
	SignalAssetType SignalKind = "asset_type"
	// SignalToolRan — a coverage anchor proves one of the named tools ran.
	SignalToolRan SignalKind = "tool_ran"
	// SignalFindingTool — a finding was raised by one of the named tools.
	SignalFindingTool SignalKind = "finding_tool"
	// SignalAnyFinding — at least one finding exists at all.
	SignalAnyFinding SignalKind = "any_finding"
)

// Signal is a deterministic completion condition over run state. Values are
// matched case-insensitively and ANY match satisfies the signal.
type Signal struct {
	Kind   SignalKind `json:"kind,omitempty"`
	Values []string   `json:"values,omitempty"`
}

// Goal is one node of the tree.
type Goal struct {
	ID       string     `json:"id"`
	ParentID string     `json:"parent_id,omitempty"`
	Title    string     `json:"title"`
	Status   GoalStatus `json:"status"`
	Signal   Signal     `json:"signal,omitempty"`
	// Detail says WHY the status is what it is ("endpoint asset present",
	// "no coverage anchor for dirfuzz/gobuster"), so a pending goal is an
	// explanation rather than an accusation.
	Detail    string    `json:"detail,omitempty"`
	UpdatedAt time.Time `json:"updated_at,omitempty"`
}

// GoalTree is an engagement's objectives as a tracked tree. The nodes are a flat
// slice in insertion order (roots before their children), which keeps it trivial
// to persist and to render deterministically.
type GoalTree struct {
	Goals []Goal `json:"goals"`
}

// Len reports the node count.
func (g *GoalTree) Len() int {
	if g == nil {
		return 0
	}
	return len(g.Goals)
}

// Roots returns the objective-level goals.
func (g *GoalTree) Roots() []Goal {
	if g == nil {
		return nil
	}
	var out []Goal
	for _, n := range g.Goals {
		if n.ParentID == "" {
			out = append(out, n)
		}
	}
	return out
}

// Children returns a goal's direct children.
func (g *GoalTree) Children(id string) []Goal {
	if g == nil {
		return nil
	}
	var out []Goal
	for _, n := range g.Goals {
		if n.ParentID == id {
			out = append(out, n)
		}
	}
	return out
}

// Get returns a goal by ID.
func (g *GoalTree) Get(id string) (Goal, bool) {
	if g == nil {
		return Goal{}, false
	}
	for _, n := range g.Goals {
		if n.ID == id {
			return n, true
		}
	}
	return Goal{}, false
}

// SetStatus sets a goal's status explicitly (the operator closing a manual goal,
// or marking one blocked). It returns false for an unknown ID rather than
// inventing a goal.
func (g *GoalTree) SetStatus(id string, s GoalStatus, detail string) bool {
	if g == nil {
		return false
	}
	for i := range g.Goals {
		if g.Goals[i].ID == id {
			g.Goals[i].Status = s
			g.Goals[i].Detail = detail
			g.Goals[i].UpdatedAt = time.Now().UTC()
			return true
		}
	}
	return false
}

// Completion is a goal's progress: how many of its leaf goals are met. A leaf
// counts for itself, so a tree with no children still reports 0/1 or 1/1.
type Completion struct {
	GoalID  string `json:"goal_id"`
	Title   string `json:"title"`
	Met     int    `json:"met"`
	Total   int    `json:"total"`
	Percent int    `json:"percent"`
}

// String renders one completion row.
func (c Completion) String() string {
	return fmt.Sprintf("%s — %d/%d (%d%%)", c.Title, c.Met, c.Total, c.Percent)
}

// leaves returns the leaf goals under id (id itself when it has no children).
func (g *GoalTree) leaves(id string) []Goal {
	kids := g.Children(id)
	if len(kids) == 0 {
		if n, ok := g.Get(id); ok {
			return []Goal{n}
		}
		return nil
	}
	var out []Goal
	for _, k := range kids {
		out = append(out, g.leaves(k.ID)...)
	}
	return out
}

// CompletionOf reports one goal's leaf completion. A GoalManual leaf counts
// toward the total but is only met when a human closed it, so "the run finished"
// never silently includes work a person still owes.
func (g *GoalTree) CompletionOf(id string) Completion {
	n, _ := g.Get(id)
	leaves := g.leaves(id)
	met := 0
	for _, l := range leaves {
		if l.Status == GoalMet {
			met++
		}
	}
	c := Completion{GoalID: id, Title: n.Title, Met: met, Total: len(leaves)}
	if c.Total > 0 {
		c.Percent = met * 100 / c.Total
	}
	return c
}

// PerGoalCompletion reports completion for every objective-level goal — the
// per-goal progress line a benchmark or a report footer prints.
func (g *GoalTree) PerGoalCompletion() []Completion {
	var out []Completion
	for _, r := range g.Roots() {
		out = append(out, g.CompletionOf(r.ID))
	}
	return out
}

// OverallCompletion reports completion across every leaf in the tree.
func (g *GoalTree) OverallCompletion() Completion {
	if g == nil {
		return Completion{}
	}
	met, total := 0, 0
	for _, n := range g.Goals {
		if len(g.Children(n.ID)) > 0 {
			continue // branch
		}
		total++
		if n.Status == GoalMet {
			met++
		}
	}
	c := Completion{Title: "all objectives", Met: met, Total: total}
	if total > 0 {
		c.Percent = met * 100 / total
	}
	return c
}

// AllMet reports whether every leaf goal reached a terminal status — met,
// blocked, or a manual goal a human closed. It is the condition behind the
// ReasonGoalsMet ending, and it is deliberately strict: an empty tree is NOT
// "all goals met", because a run with no stated objectives has not achieved
// them, it just never named any.
func (g *GoalTree) AllMet() bool {
	if g == nil || len(g.Goals) == 0 {
		return false
	}
	for _, n := range g.Goals {
		if len(g.Children(n.ID)) > 0 {
			continue
		}
		switch n.Status {
		case GoalMet, GoalBlocked:
		default:
			return false
		}
	}
	return true
}

// Reconcile re-derives every automatic goal's status from the run's state, then
// rolls the result up to the branches. It is idempotent and safe to call as
// often as you like — nothing here writes to the state it reads.
func (g *GoalTree) Reconcile(st *state.State) {
	if g == nil || st == nil {
		return
	}
	idx := indexState(st)
	now := time.Now().UTC()
	// Leaves first.
	for i := range g.Goals {
		n := &g.Goals[i]
		if len(g.Children(n.ID)) > 0 {
			continue
		}
		if n.Status == GoalBlocked || n.Signal.Kind == SignalNone {
			continue // explicitly blocked, or a human's to close
		}
		ok, detail := idx.satisfies(n.Signal)
		switch {
		case ok:
			if n.Status != GoalMet {
				n.UpdatedAt = now
			}
			n.Status, n.Detail = GoalMet, detail
		default:
			if n.Status == GoalMet {
				n.UpdatedAt = now // regressed (state replaced on resume)
			}
			n.Status, n.Detail = GoalPending, detail
		}
	}
	// Then branches, deepest-last is unnecessary: the tree is two levels by
	// construction, and a deeper tree still converges because a branch's status
	// is read from its children's, which were just set.
	for i := range g.Goals {
		n := &g.Goals[i]
		kids := g.Children(n.ID)
		if len(kids) == 0 {
			continue
		}
		met, blocked := 0, 0
		for _, k := range kids {
			switch k.Status {
			case GoalMet:
				met++
			case GoalBlocked:
				blocked++
			}
		}
		switch {
		case met+blocked == len(kids):
			n.Status = GoalMet
		case met > 0:
			n.Status = GoalActive
		default:
			n.Status = GoalPending
		}
		n.Detail = fmt.Sprintf("%d/%d sub-goals met", met, len(kids))
		n.UpdatedAt = now
	}
}

// stateIndex is a cheap read-only view of the state a signal can be checked
// against. Built once per Reconcile so a 40-node tree is one pass over state,
// not forty.
type stateIndex struct {
	assetTypes  map[string]int
	toolsRan    map[string]int
	findingTool map[string]int
	findings    int
}

func indexState(st *state.State) stateIndex {
	idx := stateIndex{
		assetTypes:  map[string]int{},
		toolsRan:    map[string]int{},
		findingTool: map[string]int{},
	}
	for _, a := range st.Assets() {
		idx.assetTypes[strings.ToLower(a.Type)]++
	}
	for _, c := range st.Coverage() {
		if c.Kind == state.CoverageAction {
			idx.toolsRan[strings.ToLower(c.Ref)]++
		}
	}
	for _, f := range st.Findings() {
		idx.findings++
		idx.findingTool[strings.ToLower(f.Tool)]++
	}
	return idx
}

// satisfies evaluates one signal, returning the reason either way so a goal can
// explain itself.
func (idx stateIndex) satisfies(s Signal) (bool, string) {
	switch s.Kind {
	case SignalAssetType:
		for _, v := range s.Values {
			if n := idx.assetTypes[strings.ToLower(v)]; n > 0 {
				return true, fmt.Sprintf("%d %s asset(s) discovered", n, strings.ToLower(v))
			}
		}
		return false, "no " + strings.Join(s.Values, "/") + " asset discovered"
	case SignalToolRan:
		for _, v := range s.Values {
			if n := idx.toolsRan[strings.ToLower(v)]; n > 0 {
				return true, fmt.Sprintf("%s ran (%d action(s) recorded)", strings.ToLower(v), n)
			}
		}
		return false, "none of " + strings.Join(s.Values, "/") + " ran"
	case SignalFindingTool:
		for _, v := range s.Values {
			if n := idx.findingTool[strings.ToLower(v)]; n > 0 {
				return true, fmt.Sprintf("%d finding(s) from %s", n, strings.ToLower(v))
			}
		}
		return false, "no finding from " + strings.Join(s.Values, "/")
	case SignalAnyFinding:
		if idx.findings > 0 {
			return true, fmt.Sprintf("%d finding(s) recorded", idx.findings)
		}
		return false, "no findings yet"
	}
	return false, ""
}

// ── decomposition ───────────────────────────────────────────────────────────

// subGoal is one template row: a title and the signal that closes it.
type subGoal struct {
	title  string
	signal Signal
}

// template is a decomposition: the keywords that select it and the sub-goals it
// expands to. Order matters — the first template whose keyword appears in the
// objective wins, so the more specific ones come first.
type template struct {
	name     string
	keywords []string
	subs     []subGoal
}

// templates are deterministic and deliberately few. They encode the methodology
// tyto already runs (the web battery, endpoint injection, service enumeration),
// so a decomposed objective describes work the engine can actually do rather
// than aspirations it cannot.
var templates = []template{
	{
		name:     "api",
		keywords: []string{"api", "endpoint", "graphql", "rest"},
		subs: []subGoal{
			{"discover API endpoints", Signal{SignalAssetType, []string{"endpoint", "url"}}},
			{"map the API surface (docs, schema, introspection)", Signal{SignalToolRan, []string{"apidocs", "graphqlcheck", "jsmine"}}},
			{"test authentication and session handling", Signal{SignalToolRan, []string{"jwtcheck", "cookieaudit", "accesscontrol", "login"}}},
			{"test parameters for injection", Signal{SignalToolRan, []string{"webinject", "sqliexploit", "ssti", "redircheck"}}},
		},
	},
	{
		name:     "web",
		keywords: []string{"web", "site", "portal", "application", "app", "http"},
		subs: []subGoal{
			{"fingerprint the web surface", Signal{SignalToolRan, []string{"httpprobe", "niktoadapter", "nucleiscan"}}},
			{"discover content and endpoints", Signal{SignalAssetType, []string{"endpoint", "url"}}},
			{"check transport, headers and cookies", Signal{SignalToolRan, []string{"corscheck", "cookieaudit", "httpmethods", "hostheader"}}},
			{"test inputs for injection", Signal{SignalToolRan, []string{"webinject", "sqliexploit", "ssti", "sqlmapadapter"}}},
			{"look for exposed secrets and repositories", Signal{SignalToolRan, []string{"dotgit", "secretscan", "jsmine"}}},
		},
	},
	{
		name:     "identity",
		keywords: []string{"identity", "credential", "password", "auth", "active directory", "domain controller", "kerberos", "ldap"},
		subs: []subGoal{
			{"enumerate the directory", Signal{SignalToolRan, []string{"ldapenum", "smbenum", "kerberoast"}}},
			{"test for weak or default credentials", Signal{SignalToolRan, []string{"defaultcreds", "hydra", "login"}}},
			{"hunt exposed credential material", Signal{SignalToolRan, []string{"secretscan", "dotgit", "emailsec"}}},
		},
	},
	{
		name:     "network",
		keywords: []string{"network", "infrastructure", "infra", "host", "port", "service", "server", "perimeter"},
		subs: []subGoal{
			{"enumerate live hosts", Signal{SignalAssetType, []string{"host", "ip", "cidr"}}},
			{"enumerate services and versions", Signal{SignalAssetType, []string{"service"}}},
			{"run service-specific checks", Signal{SignalToolRan, []string{"ftpcheck", "smbenum", "defaultcreds", "portscan", "nmapscan"}}},
			{"match known vulnerabilities to versions", Signal{SignalToolRan, []string{"cvematch", "nucleiscan", "exploitdb"}}},
		},
	},
	{
		name:     "surface",
		keywords: []string{"subdomain", "dns", "domain", "external", "attack surface", "recon", "asset"},
		subs: []subGoal{
			{"enumerate DNS and subdomains", Signal{SignalAssetType, []string{"domain"}}},
			{"probe what is reachable", Signal{SignalToolRan, []string{"httpprobe", "netsweep", "portscan"}}},
			{"check for takeover and exposed repositories", Signal{SignalToolRan, []string{"dotgit", "secretscan", "dnsenum"}}},
		},
	},
}

// defaultSubs is the decomposition for an objective no template matches — a
// stated goal still gets a tracked shape rather than being dropped. It mirrors
// the honest arc of any engagement: discover, exercise, substantiate, and the
// write-up a human owns.
var defaultSubs = []subGoal{
	{"discover the in-scope surface", Signal{SignalAssetType, []string{"host", "service", "domain", "url", "endpoint"}}},
	{"exercise the surface with the methodology", Signal{SignalToolRan, []string{
		"httpprobe", "portscan", "nmapscan", "nucleiscan", "corscheck", "httpmethods",
		"cookieaudit", "apidocs", "graphqlcheck", "webinject", "sqliexploit", "ssti",
		"redircheck", "dotgit", "secretscan", "dirfuzz", "gobuster", "spacrawl"}}},
	{"substantiate at least one finding", Signal{SignalAnyFinding, nil}},
	{"review the deliverable", Signal{}}, // manual: a human signs off, not the engine
}

// Decompose turns an engagement's objectives into a tracked tree. It is pure and
// deterministic: the same objectives always produce the same tree, so a
// benchmark's per-goal numbers are comparable across runs.
func Decompose(objectives []string) *GoalTree {
	t := &GoalTree{}
	n := 0
	for _, raw := range objectives {
		obj := strings.TrimSpace(raw)
		if obj == "" {
			continue
		}
		n++
		rootID := fmt.Sprintf("G%d", n)
		t.Goals = append(t.Goals, Goal{ID: rootID, Title: obj, Status: GoalPending})
		subs, kind := selectTemplate(obj)
		for i, s := range subs {
			status := GoalPending
			if s.signal.Kind == SignalNone {
				status = GoalManual
			}
			t.Goals = append(t.Goals, Goal{
				ID:       fmt.Sprintf("%s.%d", rootID, i+1),
				ParentID: rootID,
				Title:    s.title,
				Status:   status,
				Signal:   s.signal,
			})
		}
		// Record which decomposition was used, so an operator can see why an
		// objective expanded the way it did.
		t.SetStatus(rootID, GoalPending, "decomposed with the "+kind+" template")
	}
	return t
}

// selectTemplate picks the decomposition for one objective, returning the
// sub-goals and the template's name.
func selectTemplate(objective string) ([]subGoal, string) {
	low := strings.ToLower(objective)
	for _, tpl := range templates {
		for _, k := range tpl.keywords {
			if containsWord(low, k) {
				return tpl.subs, tpl.name
			}
		}
	}
	return defaultSubs, "generic"
}

// containsWord matches a keyword on a word boundary, so "app" does not match
// "happen" and "api" does not match "rapid".
func containsWord(hay, needle string) bool {
	if strings.Contains(needle, " ") {
		return strings.Contains(hay, needle)
	}
	for i := 0; i+len(needle) <= len(hay); i++ {
		if hay[i:i+len(needle)] != needle {
			continue
		}
		if i > 0 && isWordByte(hay[i-1]) {
			continue
		}
		if j := i + len(needle); j < len(hay) && isWordByte(hay[j]) {
			continue
		}
		return true
	}
	return false
}

func isWordByte(b byte) bool {
	return b == '_' || (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// RenderGoals renders the tree as the report's goal section: every objective,
// its completion, and each sub-goal's status with the reason behind it.
func RenderGoals(g *GoalTree) string {
	if g == nil || len(g.Goals) == 0 {
		return "No objectives were stated for this engagement, so there is no goal tree to report.\n"
	}
	var b strings.Builder
	overall := g.OverallCompletion()
	fmt.Fprintf(&b, "Goal completion: %d/%d sub-goals met (%d%%)\n\n", overall.Met, overall.Total, overall.Percent)
	for _, root := range g.Roots() {
		c := g.CompletionOf(root.ID)
		fmt.Fprintf(&b, "- [%s] %s — %d/%d (%d%%)\n", root.Status, root.Title, c.Met, c.Total, c.Percent)
		kids := g.Children(root.ID)
		sort.SliceStable(kids, func(i, j int) bool { return kids[i].ID < kids[j].ID })
		for _, k := range kids {
			line := fmt.Sprintf("    - [%s] %s", k.Status, k.Title)
			if k.Detail != "" {
				line += " — " + k.Detail
			}
			b.WriteString(line + "\n")
		}
	}
	return b.String()
}
