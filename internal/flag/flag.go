// Package flag extracts capture-the-flag flags from what the arsenal already
// captured, with the provenance that says where each one came from.
//
// WHY THIS IS A PACKAGE AND NOT A GREP. At a competition the deliverable is a
// short string, and the operator's real problem is not finding it once — it is
// keeping track of forty of them across twenty challenges while an agent works
// in parallel, and being able to answer "where did this come from?" when one
// turns out to be wrong. So a flag here is a RECORD: the string, the tool that
// produced it, the target it came from, the action id, and the surrounding text
// it was cut out of.
//
// WHAT IT DELIBERATELY DOES NOT DO:
//
//   - It does not submit anything. A scoreboard API is event-specific, usually
//     authenticated, and submitting a wrong flag can cost points or trip rate
//     limits. The operator submits; this tells them what to submit.
//   - It does not decide a flag is correct. A string that matches the shape is a
//     CANDIDATE. The format is public, so a challenge's own source, its
//     instructions, a decoy file or the operator's own payload can all match —
//     and the distinction between "found a flag" and "found something
//     flag-shaped" is exactly the distinction this project refuses to blur
//     anywhere else.
//   - It does not touch findings. A flag is not a vulnerability; a report that
//     mixed them would be a report that cannot be handed to either audience.
package flag

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// defaultPatterns are the flag shapes nearly every event uses. A contest
// profile can add one of its own (contest.flag_pattern); it never replaces
// these, because an event that uses a custom format usually still has a few
// challenges in the common one.
var defaultPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\bflag\{[^}\n]{1,200}\}`),
	regexp.MustCompile(`(?i)\bctf\{[^}\n]{1,200}\}`),
	regexp.MustCompile(`(?i)\bHTB\{[^}\n]{1,200}\}`),
	regexp.MustCompile(`(?i)\bpicoCTF\{[^}\n]{1,200}\}`),
	// A bare 32-hex "flag: <hash>" idiom, common in older boxes. Requires the
	// label, because a loose 32-hex match would collect every MD5 on the wire.
	regexp.MustCompile(`(?i)\bflag\s*[:=]\s*([0-9a-f]{32})\b`),
}

// Candidate is one flag-shaped string and where it came from.
type Candidate struct {
	// Value is the matched string, exactly as it appeared.
	Value string `json:"value"`
	// Tool, Target and ActionID say which action produced the text it was cut
	// from. Without these a flag is a string in a file and an operator cannot
	// tell which challenge it belongs to.
	Tool     string `json:"tool,omitempty"`
	Target   string `json:"target,omitempty"`
	ActionID string `json:"action_id,omitempty"`
	// Context is the surrounding text, bounded. It is what lets an operator see
	// at a glance whether this is the challenge's answer or the challenge's
	// instructions quoting the format.
	Context string `json:"context,omitempty"`
	// Pattern is which rule matched, so a custom event format is
	// distinguishable from the generic fallbacks.
	Pattern string `json:"pattern,omitempty"`
	// Echo marks a candidate that appears to be the operator's OWN payload
	// coming back — the single most common false flag. See markEchoes.
	Echo bool `json:"echo,omitempty"`
}

// contextRadius bounds the text kept around a match.
const contextRadius = 90

// Extractor finds candidates in captured text.
type Extractor struct {
	patterns []*regexp.Regexp
	// sent holds text the operator sent to the target this run, so a candidate
	// that is merely our own payload reflected can be marked rather than
	// celebrated.
	sent []string
}

// New builds an extractor, optionally with an event-specific pattern from the
// contest profile. An uncompilable extra pattern is an error rather than a
// silent fallback to the defaults: the operator who typed it would otherwise
// believe their format was covered.
func New(extra string) (*Extractor, error) {
	e := &Extractor{patterns: append([]*regexp.Regexp(nil), defaultPatterns...)}
	if p := strings.TrimSpace(extra); p != "" {
		re, err := regexp.Compile(p)
		if err != nil {
			return nil, fmt.Errorf("contest flag_pattern does not compile: %w", err)
		}
		e.patterns = append([]*regexp.Regexp{re}, e.patterns...)
	}
	return e, nil
}

// NoteSent records text the run sent to a target, so Extract can mark a
// candidate that is just that text coming back. A challenge that echoes your
// input will happily echo `flag{test}` at you.
func (e *Extractor) NoteSent(text string) {
	if t := strings.TrimSpace(text); t != "" {
		e.sent = append(e.sent, t)
	}
}

// Extract finds every candidate in one piece of captured text.
func (e *Extractor) Extract(text, tool, target, actionID string) []Candidate {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	var out []Candidate
	seen := map[string]bool{}
	for _, re := range e.patterns {
		for _, loc := range re.FindAllStringIndex(text, -1) {
			val := text[loc[0]:loc[1]]
			// The 32-hex form captures a group; prefer it when present so the
			// recorded value is the flag rather than the label plus the flag.
			if m := re.FindStringSubmatch(val); len(m) > 1 && strings.TrimSpace(m[1]) != "" {
				val = m[1]
			}
			key := tool + "\x00" + target + "\x00" + val
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, Candidate{
				Value: val, Tool: tool, Target: target, ActionID: actionID,
				Context: contextAround(text, loc[0], loc[1]),
				Pattern: re.String(),
				Echo:    e.isEcho(val),
			})
		}
	}
	return out
}

// isEcho reports whether a candidate looks like the run's own payload returning.
func (e *Extractor) isEcho(val string) bool {
	for _, s := range e.sent {
		if strings.Contains(s, val) {
			return true
		}
	}
	return false
}

func contextAround(text string, start, end int) string {
	lo := start - contextRadius
	if lo < 0 {
		lo = 0
	}
	hi := end + contextRadius
	if hi > len(text) {
		hi = len(text)
	}
	ctx := strings.TrimSpace(text[lo:hi])
	ctx = strings.ReplaceAll(ctx, "\n", " ")
	ctx = strings.Join(strings.Fields(ctx), " ")
	return ctx
}

// Set is a run's collected candidates, deduplicated by value.
type Set struct {
	byValue map[string]Candidate
}

// NewSet makes an empty set.
func NewSet() *Set { return &Set{byValue: map[string]Candidate{}} }

// Add records candidates, keeping the FIRST provenance for a repeated value and
// preferring a non-echo sighting over an echo one: if a flag was both reflected
// from our payload somewhere and produced by the target somewhere else, the
// second sighting is the interesting one.
func (s *Set) Add(cs ...Candidate) {
	if s.byValue == nil {
		s.byValue = map[string]Candidate{}
	}
	for _, c := range cs {
		existing, ok := s.byValue[c.Value]
		if !ok {
			s.byValue[c.Value] = c
			continue
		}
		if existing.Echo && !c.Echo {
			s.byValue[c.Value] = c
		}
	}
}

// All returns the candidates, echoes last and otherwise sorted by value, so the
// listing is deterministic and the likely-real ones are at the top.
func (s *Set) All() []Candidate {
	out := make([]Candidate, 0, len(s.byValue))
	for _, c := range s.byValue {
		out = append(out, c)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Echo != out[j].Echo {
			return !out[i].Echo
		}
		return out[i].Value < out[j].Value
	})
	return out
}

// Len is how many distinct candidates were collected.
func (s *Set) Len() int { return len(s.byValue) }

// Render is the operator-facing listing.
func (s *Set) Render() string {
	all := s.All()
	if len(all) == 0 {
		return "no flag-shaped strings in anything this run captured.\n" +
			"That is a real answer: it means nothing the arsenal read contained one, " +
			"not that there is nothing to find.\n"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d flag candidate(s). These are CANDIDATES: the format is public, so a "+
		"challenge's own instructions, a decoy, or your own payload can match it.\n\n", len(all))
	for _, c := range all {
		mark := " "
		if c.Echo {
			mark = "!"
		}
		fmt.Fprintf(&b, " [%s] %s\n", mark, c.Value)
		if c.Tool != "" || c.Target != "" {
			fmt.Fprintf(&b, "       from %s against %s\n", orDash(c.Tool), orDash(c.Target))
		}
		if c.Context != "" {
			fmt.Fprintf(&b, "       context: %s\n", truncate(c.Context, 160))
		}
		if c.Echo {
			b.WriteString("       ! this looks like text THIS RUN SENT coming back. " +
				"Probably a reflection, not a capture.\n")
		}
	}
	b.WriteString("\nNothing is submitted for you: a scoreboard is event-specific and a wrong " +
		"submission can cost points.\n")
	return b.String()
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// NewSetWith is a convenience for building a set from candidates in one call.
func NewSetWith(cs ...Candidate) *Set {
	s := NewSet()
	s.Add(cs...)
	return s
}
