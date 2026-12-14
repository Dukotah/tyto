package chain

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Status is where a stage got to.
type Status string

const (
	StatusPending   Status = "pending"
	StatusSkipped   Status = "skipped" // preconditions not met
	StatusDenied    Status = "denied"  // the guard denied it at the stage boundary
	StatusHeld      Status = "held"    // approval required and not granted
	StatusFailed    Status = "failed"  // ran, did not succeed
	StatusSucceeded Status = "succeeded"
)

// StageAction is the action a stage runs. Param and target values may reference
// state carried from earlier stages with ${name}; that substitution is what makes
// a chain a chain rather than three unrelated actions.
type StageAction struct {
	Tool   string            `json:"tool"`
	Target string            `json:"target"`
	Params map[string]string `json:"params,omitempty"`
	// Rationale is recorded in the audit log and the report.
	Rationale string `json:"rationale,omitempty"`
}

// Stage is one link: preconditions -> action -> gained capability.
type Stage struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Requires are the capabilities that must already be in the ledger. A stage
	// whose preconditions are unmet is SKIPPED, never attempted.
	Requires []Requirement `json:"requires,omitempty"`
	Action   StageAction   `json:"action"`
	// Gains are the capabilities this stage grants IF it succeeds. Nothing is
	// granted for a stage that was skipped, denied, held or failed.
	Gains []Capability `json:"gains,omitempty"`
	// Destructive marks a stage whose action can change or destroy target state.
	// Such a stage must present a blast-radius preview before approval (F9).
	Destructive bool `json:"destructive,omitempty"`
	// Proof is an optional regexp the stage's OUTPUT must match for the stage to
	// count as succeeded. It exists because a tool's Success flag means "the tool
	// ran", not "the step worked": the login tool, for instance, reports success
	// for a REJECTED credential. Without a proof pattern a chain would grant a
	// session capability for a failed login, which is exactly the inflation the
	// capability ledger exists to avoid. No pattern means the tool's own Success
	// flag is taken at face value.
	Proof string `json:"proof,omitempty"`
	// Carries names the state keys this stage is expected to extract from its
	// result and hand to later stages. Extract does the extracting; this is the
	// declaration, so a replay can be checked against it.
	Carries []CarryRule `json:"carries,omitempty"`

	// --- recorded at execution time ---
	Status    Status            `json:"status"`
	Verdict   string            `json:"verdict,omitempty"` // the guard's verdict for this stage
	Reason    string            `json:"reason,omitempty"`
	StartedAt time.Time         `json:"started_at,omitempty"`
	EndedAt   time.Time         `json:"ended_at,omitempty"`
	Carried   map[string]string `json:"carried,omitempty"` // what this stage contributed
	Preview   *Preview          `json:"preview,omitempty"`
	Output    string            `json:"output,omitempty"` // bounded excerpt, for the report
	// Granted is what the LEDGER ACTUALLY ACCEPTED from this stage's Gains, as
	// opposed to what the stage declared it would gain. It is written in exactly
	// one place — the executor's success path, after the proof pattern matched —
	// and it is the single fact both the ledger and the stage's capability
	// finding are derived from, so the two can never claim different things
	// about the same stage (see finding.go). A gain the ledger refused as a
	// repeat is absent here: re-proving a capability is not a second crossing.
	Granted []Capability `json:"granted,omitempty"`
	// AdapterFindings records what this stage's own adapter reported, by the
	// identities the state store indexes a finding under. Identities and not a
	// count, because the count answers the wrong question: `cmdexec` re-emits
	// the same RCE finding on every stage that reuses the shell it already
	// proved, and the corpus folds all of them onto one row. A count would
	// therefore say "the adapter spoke for this stage" about eight stages that
	// between them added one finding — which is exactly how a root shell ended
	// up with no finding behind it. What decides whether a grant needs a finding
	// of its own is whether the adapter contributed anything NEW here (see
	// finding.go). Recorded even for a stage that then failed its proof, because
	// a reader is entitled to know the tool reported something while the stage
	// was credited with nothing.
	AdapterFindings []AdapterFinding `json:"adapter_findings,omitempty"`
}

// AdapterFinding is one finding a stage's adapter reported, recorded by the
// identities the state store will index it under (state.Finding.Identities).
// The title rides along so the chain record is readable by a human; the
// identities are what the no-double-counting rule compares.
type AdapterFinding struct {
	Title      string   `json:"title,omitempty"`
	Identities []string `json:"identities,omitempty"`
}

// CarryRule extracts one named value out of a stage's output with a regexp
// (first capture group), so the state a chain carries forward is declared in the
// chain and reproducible on replay rather than improvised by a model.
type CarryRule struct {
	Name    string `json:"name"`
	Pattern string `json:"pattern"`
}

// Chain is a typed multi-stage chain, persisted with the state it carries.
type Chain struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Engagement string    `json:"engagement,omitempty"`
	ScopeHash  string    `json:"scope_hash,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	// Carried is the live state the chain passes between stages. It is persisted
	// WITH the chain: that, plus the declared CarryRules, is what makes a recorded
	// chain replayable instead of merely readable.
	Carried map[string]string `json:"carried,omitempty"`
	Stages  []*Stage          `json:"stages"`
	// Ledger is the capability ledger as it stood when the chain finished.
	LedgerCaps []Capability `json:"ledger,omitempty"`
	Depth      int          `json:"depth"`
	MaxDepth   int          `json:"max_depth"`
	Rungs      []Rung       `json:"rungs,omitempty"`
}

// New builds a chain with pending stages.
func New(id, name string, stages ...*Stage) *Chain {
	c := &Chain{ID: id, Name: name, CreatedAt: time.Now().UTC(),
		Carried: map[string]string{}, Stages: stages, MaxDepth: MaxDepth()}
	for _, s := range c.Stages {
		if s.Status == "" {
			s.Status = StatusPending
		}
	}
	return c
}

// Validate checks the chain is well-formed before anything executes: unique
// non-empty stage ids, a tool and target on every stage, known capability kinds
// on every gain, and compilable carry patterns.
func (c *Chain) Validate() error {
	if strings.TrimSpace(c.ID) == "" {
		return fmt.Errorf("chain: empty id")
	}
	if len(c.Stages) == 0 {
		return fmt.Errorf("chain %s: no stages", c.ID)
	}
	seen := map[string]bool{}
	for i, s := range c.Stages {
		if strings.TrimSpace(s.ID) == "" {
			return fmt.Errorf("chain %s: stage %d has no id", c.ID, i)
		}
		if seen[s.ID] {
			return fmt.Errorf("chain %s: duplicate stage id %q", c.ID, s.ID)
		}
		seen[s.ID] = true
		if strings.TrimSpace(s.Action.Tool) == "" || strings.TrimSpace(s.Action.Target) == "" {
			return fmt.Errorf("chain %s stage %s: action needs a tool and a target", c.ID, s.ID)
		}
		for _, g := range s.Gains {
			if _, ok := TierOf(g.Kind); !ok {
				return fmt.Errorf("chain %s stage %s: unknown capability kind %q", c.ID, s.ID, g.Kind)
			}
		}
		if s.Proof != "" {
			if _, err := regexp.Compile(s.Proof); err != nil {
				return fmt.Errorf("chain %s stage %s: proof pattern: %w", c.ID, s.ID, err)
			}
		}
		for _, cr := range s.Carries {
			if strings.TrimSpace(cr.Name) == "" {
				return fmt.Errorf("chain %s stage %s: carry rule with no name", c.ID, s.ID)
			}
			if _, err := regexp.Compile(cr.Pattern); err != nil {
				return fmt.Errorf("chain %s stage %s: carry %q pattern: %w", c.ID, s.ID, cr.Name, err)
			}
		}
	}
	return nil
}

var carryRef = regexp.MustCompile(`\$\{([A-Za-z0-9_.-]+)\}`)

// Expand substitutes ${name} references from the carried state. An unresolved
// reference is left verbatim and reported, so a stage never silently runs against
// a target string containing a placeholder.
func Expand(s string, carried map[string]string) (string, []string) {
	var missing []string
	out := carryRef.ReplaceAllStringFunc(s, func(m string) string {
		name := carryRef.FindStringSubmatch(m)[1]
		if v, ok := carried[name]; ok {
			return v
		}
		missing = append(missing, name)
		return m
	})
	return out, missing
}

// resolve expands a stage's action against the carried state.
func (s *Stage) resolve(carried map[string]string) (StageAction, []string) {
	a := StageAction{Tool: s.Action.Tool, Rationale: s.Action.Rationale}
	var missing []string
	t, m := Expand(s.Action.Target, carried)
	a.Target = t
	missing = append(missing, m...)
	if len(s.Action.Params) > 0 {
		a.Params = make(map[string]string, len(s.Action.Params))
		for k, v := range s.Action.Params {
			pv, pm := Expand(v, carried)
			a.Params[k] = pv
			missing = append(missing, pm...)
		}
	}
	return a, missing
}

// extract applies the stage's carry rules to its output.
func (s *Stage) extract(output string) map[string]string {
	if len(s.Carries) == 0 {
		return nil
	}
	got := map[string]string{}
	for _, cr := range s.Carries {
		re, err := regexp.Compile(cr.Pattern)
		if err != nil {
			continue
		}
		if m := re.FindStringSubmatch(output); len(m) > 1 {
			got[cr.Name] = m[1]
		} else if len(m) == 1 {
			got[cr.Name] = m[0]
		}
	}
	if len(got) == 0 {
		return nil
	}
	return got
}

// proven reports whether the stage's output satisfies its proof pattern. A
// stage with no pattern is proven by the tool's own Success flag alone.
//
// One class of proof gets a stronger test than a bare regexp match: a proof that
// asserts a PRIVILEGED identity — root, or an equivalent. uid=0(root) is the
// clearest example and the reason issue #37 exists. The default sudoers lecture
// prints "Running a command as uid=0(root) is logged and audited" verbatim, so a
// read-only `sudo -n -l` already carries the string; and a GTFOBins escape prints
// uid=0(root) in its OWN stdout on a host where nothing in fact escalated. Either
// one satisfies a bare `uid=0\(root\)` regexp over raw, target-authored output,
// and the escalation rung is the one capability a client's report may not get
// wrong.
//
// A privilege CLAIM is therefore read off a before→after TRANSITION in canonical
// id(1) readouts, never off a single string match: an earlier readout showing a
// lower-privileged identity, the LAST readout (the readback tyto's own chain
// issues after the escalation) showing the privileged one, and no explicit
// "no privilege change" verdict anywhere in between. A banner the target chose to
// print shows no transition at all; a refused escalation's readback shows the old
// identity last. Both grant nothing. The two reproductions are pinned in
// privesc_audit_test.go.
func (s *Stage) proven(output string) bool {
	if s.Proof == "" {
		return true
	}
	re, err := regexp.Compile(s.Proof)
	if err != nil {
		return false // an uncompilable pattern proves nothing
	}
	if !re.MatchString(output) {
		return false
	}
	if proofClaimsPrivilegedIdentity(s.Proof) {
		return privilegeTransitionObserved(re, output)
	}
	return true
}

// privEscalationProofSentinels are the substrings that mark a proof pattern as a
// claim of PRIVILEGED identity — root, or the Windows SYSTEM equivalent — as
// opposed to merely AN identity, which is how a foothold stage legitimately
// proves it ran a command (that proof says "a command ran and here is who I am",
// a fact the returned id line genuinely establishes). A privilege claim is the
// one a target can forge by echoing a banner, so it is the claim that may not
// rest on a bare match. Matched against the pattern text, case-insensitively.
//
// `uid=\d+` and a bare `administrator`/`nt authority` are deliberately NOT here:
// a foothold identity proof uses them and must keep its single-match behaviour.
// Only the root/SYSTEM markers below trip the transition test.
var privEscalationProofSentinels = []string{
	`uid=0`, `\(root\)`, `(root)`, `^root$`, `nt authority\system`,
}

func proofClaimsPrivilegedIdentity(pattern string) bool {
	low := strings.ToLower(pattern)
	for _, sentinel := range privEscalationProofSentinels {
		if strings.Contains(low, strings.ToLower(sentinel)) {
			return true
		}
	}
	return false
}

// idReadout matches a canonical id(1) output line: uid=N(name) immediately
// followed by gid=. The adjacency is the point — it excludes prose that merely
// mentions a uid (the sudoers lecture's "Running a command as uid=0(root) is
// logged" has no gid= after it), so only an actual identity readback counts as a
// reading, never a sentence a host chose to print.
var idReadout = regexp.MustCompile(`uid=\d+\([^)]*\)\s+gid=\d+`)

// noPrivChangeVerdict marks a transcript whose own analysis already concluded no
// escalation occurred. It appears in a refused escalation, and its presence alone
// sinks the grant: two mechanisms in this repo must not disagree about one
// transcript (issue #37), and this is the stricter one winning.
var noPrivChangeVerdict = regexp.MustCompile(`(?i)not[- ]escalated|no privilege change|did not change`)

// privilegeTransitionObserved reports whether output shows a genuine privilege
// transition that the privilege proof `priv` describes: at least one id readout
// that is NOT privileged (a baseline), the LAST id readout IS privileged, and no
// explicit no-privilege-change verdict. A single match, a static banner, or a
// readback that still shows the entry identity all fail closed.
func privilegeTransitionObserved(priv *regexp.Regexp, output string) bool {
	if noPrivChangeVerdict.MatchString(output) {
		return false
	}
	readouts := idReadout.FindAllString(output, -1)
	if len(readouts) < 2 {
		return false // a transition needs a before and an after
	}
	if !priv.MatchString(readouts[len(readouts)-1]) {
		return false // the final identity is not the privileged one
	}
	for _, r := range readouts[:len(readouts)-1] {
		if !priv.MatchString(r) {
			return true // a lower-privileged baseline preceded the privileged readback
		}
	}
	return false
}

// Replay returns a fresh, unexecuted copy of the chain: same stages, same
// preconditions, same carry rules, every execution record cleared. Replaying is
// how a recorded chain is re-proven (for a retest, or on a fix) without anyone
// retyping it — and because the carried state is DERIVED again by the carry
// rules rather than reused, a replay cannot pass on a stale value.
func (c *Chain) Replay() *Chain {
	cp := &Chain{ID: c.ID, Name: c.Name, Engagement: c.Engagement, ScopeHash: c.ScopeHash,
		CreatedAt: time.Now().UTC(), Carried: map[string]string{}, MaxDepth: MaxDepth()}
	for _, s := range c.Stages {
		ns := &Stage{ID: s.ID, Name: s.Name, Action: s.Action, Destructive: s.Destructive,
			Proof: s.Proof, Status: StatusPending}
		ns.Requires = append([]Requirement(nil), s.Requires...)
		ns.Carries = append([]CarryRule(nil), s.Carries...)
		for _, g := range s.Gains {
			ns.Gains = append(ns.Gains, Capability{Kind: g.Kind, Target: g.Target,
				Subject: g.Subject, Note: g.Note})
		}
		if s.Action.Params != nil {
			ns.Action.Params = make(map[string]string, len(s.Action.Params))
			for k, v := range s.Action.Params {
				ns.Action.Params[k] = v
			}
		}
		cp.Stages = append(cp.Stages, ns)
	}
	return cp
}

// Save writes the chain as JSON (creating the parent directory).
func (c *Chain) Save(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

// Load reads a chain from JSON and validates it.
func Load(path string) (*Chain, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Chain
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("parse chain %s: %w", path, err)
	}
	if c.MaxDepth == 0 {
		c.MaxDepth = MaxDepth()
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// Succeeded reports how many stages ran and succeeded.
func (c *Chain) Succeeded() int {
	n := 0
	for _, s := range c.Stages {
		if s.Status == StatusSucceeded {
			n++
		}
	}
	return n
}
