package engagement

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// A CTF's published rules ARE the authorization record — and the mode exists
// because the alternative is worse.
//
// WHY THIS MODE EXISTS. tyto is built for contracted work: an engagement
// carries a signed agreement, high-risk actions wait for a human, and the
// deliverable is a report a client can act on. Pointed at a capture-the-flag
// event, every one of those is friction. There is no client to sign anything,
// there is nobody awake at 3am to clear an approval prompt, and the deliverable
// is a short string, not a severity rating.
//
// An operator meeting that friction will do one of two things: give up on the
// tool, or start switching the guard off. The second is the dangerous one, and
// it is why this is a declared MODE rather than a pile of flags — a mode is
// recorded, validated and visible in the report, and a flag is not.
//
// WHAT THIS MODE RELAXES. Only things that are already enforced fields, through
// the policy list the guard already reads (see policylist.go):
//
//   - the APPROVAL PROMPT, for in-scope actions up to high risk. This is the
//     whole point: a CTF box is a disposable target the operator owns for the
//     duration, and there is no human to ask.
//   - the CATEGORY allowlist, to everything except denial of service.
//   - the RISK CEILING, to high.
//   - the RATE LIMITS, which exist to protect a client's production service and
//     have no one to protect here.
//
// WHAT THIS MODE DOES NOT RELAX, and this is the line:
//
//   - SCOPE. Still enforced, still deny_out_of_scope, with no exception. At an
//     event your challenge host is yours and the scoreboard, the infrastructure
//     and every other team's box are not. An agent that wanders onto them gets
//     you disqualified at best and prosecuted at worst, and a confused or
//     prompt-injected model is exactly the thing that would. always_allow
//     narrows what needs approval INSIDE scope; it has never been able to widen
//     scope, and there is a test for that.
//   - DENIAL OF SERVICE. Forbidden here too. It gets you banned from events for
//     the same reason it gets you fired from engagements.
//   - THE AUDIT LOG. Stays on, costs nothing, and is how you answer an
//     organiser who asks what your automation actually touched.
//   - THE EVIDENCE CONTRACT. A flag you cannot show the capture for is a flag
//     you guessed.
//
// THE PROPERTY THAT KEEPS THIS HONEST. A ctf-mode run must never be able to
// masquerade as contracted work. So the mode is written into the audit head and
// into every report, and the client deliverable REFUSES to render from a
// ctf-mode run (see internal/report). The point of the split is that the two
// kinds of work produce visibly different artefacts — not that one of them is
// the other with the brakes off.
//
// Validation fails CLOSED, like the bounty profile: a malformed contest profile
// is a load error, so `tyto engagement validate` catches it before a run.

// Contest is the CTF profile. In ctf mode it is the authorization record: the
// event, its published rules, and the operator's attestation that those rules
// permit what is about to run.
type Contest struct {
	// Event is the competition's name, as it is published. Required — it is the
	// first thing an audit reader needs and the one field that cannot be derived.
	Event string `yaml:"event"`
	// RulesURL is where the event's rules live. Required, because the
	// attestation below is an attestation ABOUT something, and a claim with no
	// referent is not a record.
	RulesURL string `yaml:"rules_url"`
	// RulesCapturedOn and RulesSHA256 pin the rules as they read on the day,
	// exactly as the bounty profile pins a program policy. Optional: an event's
	// rules are usually static for its duration, and demanding a hash would make
	// the honest path annoying enough to skip. Supplied, they are checked.
	RulesCapturedOn string `yaml:"rules_captured_on"`
	RulesSHA256     string `yaml:"rules_sha256"`
	// AutomationPermitted is the operator's explicit attestation that the
	// event's rules allow automated tooling. Required to be true: plenty of
	// competitions ban it outright, and "I did not check" is not a defence an
	// audit log should be able to record silently.
	AutomationPermitted bool `yaml:"automation_permitted"`
	// FlagPattern is an event-specific regexp for the flag format, used by the
	// flag extractor on top of the common defaults. Optional; invalid patterns
	// are a load error rather than a silent miss.
	FlagPattern string `yaml:"flag_pattern"`
	// Team and Handle are recorded for the operator's own records.
	Team   string `yaml:"team"`
	Handle string `yaml:"handle"`
}

// CTFMode reports whether this engagement runs under a contest profile.
// Validate guarantees Contest is non-nil whenever this is true.
func (e *Engagement) CTFMode() bool {
	return strings.EqualFold(strings.TrimSpace(e.Mode), "ctf")
}

// validate checks the contest profile. Everything here fails closed.
func (c *Contest) validate() error {
	if c == nil {
		return fmt.Errorf("contest profile is missing")
	}
	if strings.TrimSpace(c.Event) == "" {
		return fmt.Errorf("contest.event is required (the competition's published name)")
	}
	raw := strings.TrimSpace(c.RulesURL)
	if raw == "" {
		return fmt.Errorf("contest.rules_url is required: automation_permitted is an " +
			"attestation about a specific set of rules, and a claim with no referent is not a record")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("contest.rules_url %q is not an absolute URL", c.RulesURL)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("contest.rules_url scheme %q is not http(s)", u.Scheme)
	}
	if !c.AutomationPermitted {
		return fmt.Errorf("contest.automation_permitted must be true: many competitions ban " +
			"automated tooling, and this field is where you say you read the rules. If they " +
			"forbid it, do not run this")
	}
	if s := strings.TrimSpace(c.RulesCapturedOn); s != "" {
		if _, err := time.Parse("2006-01-02", s); err != nil {
			return fmt.Errorf("contest.rules_captured_on %q is not YYYY-MM-DD", s)
		}
	}
	if s := strings.TrimSpace(c.RulesSHA256); s != "" {
		if len(s) != 64 {
			return fmt.Errorf("contest.rules_sha256 must be a 64-character hex digest, got %d characters", len(s))
		}
		if _, err := hex.DecodeString(s); err != nil {
			return fmt.Errorf("contest.rules_sha256 is not hex: %w", err)
		}
	}
	if p := strings.TrimSpace(c.FlagPattern); p != "" {
		if _, err := regexp.Compile(p); err != nil {
			return fmt.Errorf("contest.flag_pattern does not compile: %w", err)
		}
	}
	return nil
}

// RulesDigest hashes captured rules text, for an operator pinning them.
func RulesDigest(text string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(text)))
	return hex.EncodeToString(sum[:])
}

// Summary is the one-line description of the contest, for the audit head and
// the report header.
func (c *Contest) Summary() string {
	if c == nil {
		return ""
	}
	s := c.Event
	if c.Team != "" {
		s += " (team " + c.Team + ")"
	}
	return s + " — rules: " + c.RulesURL
}
