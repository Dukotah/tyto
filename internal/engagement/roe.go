package engagement

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/dukotah/tyto/internal/action"
)

// TimeWindow is an allowed operating window in UTC "HH:MM" form.
type TimeWindow struct {
	Start string `yaml:"start"`
	End   string `yaml:"end"`
}

// Contains reports whether t (in UTC) falls within the window. Windows that
// wrap past midnight (e.g. 22:00-02:00) are supported.
func (w TimeWindow) Contains(t time.Time) bool {
	start, err1 := parseHM(w.Start)
	end, err2 := parseHM(w.End)
	if err1 != nil || err2 != nil {
		return false
	}
	mins := t.Hour()*60 + t.Minute()
	if start <= end {
		return mins >= start && mins < end
	}
	// wraps midnight
	return mins >= start || mins < end
}

// parseHM reads a testing-window bound as minutes past midnight UTC.
//
// It fails CLOSED on anything that is not exactly "H:MM" or "HH:MM" in ASCII
// digits, because a testing window is a rules-of-engagement control: it is the
// difference between acting inside the hours the client agreed to and acting
// outside them. It used to be read with fmt.Sscanf(s, "%d:%d"), which does not
// require the input to be consumed, so "22:0O" (letter O), "10:00xyz", "1:2:3",
// "9:5junk" and "+1:+2" all parsed — as 22:00, 10:00, 01:02, 09:05 and 01:02 —
// and RoE.validate() accepted them at load. Every other RoE field fails closed
// on a typo (an unknown category is a load error precisely so it cannot
// silently never-match); the window was the exception, and the operator got no
// signal either way: "22:0O" ran as 22:00 while "22:O0" — the same typo one
// character over — did not parse, leaving that engagement's window permanently
// shut.
//
// Accepted: a 1- or 2-digit hour 0-23, a single ':', exactly two minute digits
// 00-59. Rejected (deliberately, each pinned in TestParseHMStrict): trailing or
// leading junk of any kind, any whitespace (fmt skipped ANY Unicode space, so
// " 10:00" used to parse), a sign, a single-digit minute ("9:5"), a second
// colon, a non-ASCII digit, 24:00, and the empty string.
func parseHM(s string) (int, error) {
	bad := func() (int, error) {
		return 0, fmt.Errorf("invalid time %q: want UTC \"HH:MM\" (24-hour, e.g. \"09:05\" or \"22:00\")", s)
	}
	colon := strings.IndexByte(s, ':')
	if colon < 0 {
		return bad()
	}
	hs, ms := s[:colon], s[colon+1:]
	if len(hs) < 1 || len(hs) > 2 || len(ms) != 2 {
		return bad()
	}
	if !allASCIIDigits(hs) || !allASCIIDigits(ms) {
		return bad()
	}
	h, err := strconv.Atoi(hs)
	if err != nil {
		return bad()
	}
	m, err := strconv.Atoi(ms)
	if err != nil {
		return bad()
	}
	if h > 23 || m > 59 {
		return 0, fmt.Errorf("time out of range %q: hour must be 00-23 and minute 00-59", s)
	}
	return h*60 + m, nil
}

func allASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// RoE holds the rules of engagement the Scope Guard enforces.
type RoE struct {
	MaxRisk             string       `yaml:"max_risk"`
	AllowedCategories   []string     `yaml:"allowed_categories"`
	ForbiddenCategories []string     `yaml:"forbidden_categories"`
	TimeWindows         []TimeWindow `yaml:"time_windows"`
	MaxRPS              float64      `yaml:"max_requests_per_second"`
	MaxConcurrent       int          `yaml:"max_concurrent_actions"`
	// AlwaysAllow lists routine, provably-safe action shapes that may run without
	// an approval PROMPT. It does not relax a single enforcement check — see
	// PolicyEntry. Every entry carries who/when/why.
	AlwaysAllow []PolicyEntry `yaml:"always_allow"`
	// HardDeny is the floor: a matching action is denied by the guard itself,
	// before any approval gate exists to be cleared.
	HardDeny []PolicyEntry `yaml:"hard_deny"`
}

// MaxRiskLevel parses the configured risk ceiling.
func (r RoE) MaxRiskLevel() (action.RiskLevel, error) {
	return action.ParseRiskLevel(r.MaxRisk)
}

// Deadline returns the UTC instant at which the current operating window closes,
// if now falls within one. The engine uses it as a hard stop (via
// context.WithDeadline) so a run never spills past the permitted window.
//
// TimeWindows are recurring daily HH:MM windows with no calendar date, so this
// expresses "stop when today's permitted window ends," not a multi-day absolute
// deadline — that would need an explicit dated field (left for a later phase).
// ok is false when there are no windows (no time-based deadline) or now is
// outside them all (the guard already denies actions in that case). When several
// windows currently apply, the latest close wins (run as long as permitted).
func (r RoE) Deadline(now time.Time) (time.Time, bool) {
	now = now.UTC()
	nowMins := now.Hour()*60 + now.Minute()
	var best time.Time
	found := false
	for _, w := range r.TimeWindows {
		if !w.Contains(now) {
			continue
		}
		start, err1 := parseHM(w.Start)
		end, err2 := parseHM(w.End)
		if err1 != nil || err2 != nil {
			continue
		}
		endT := time.Date(now.Year(), now.Month(), now.Day(), end/60, end%60, 0, 0, time.UTC)
		// A window that wraps midnight (start > end) and currently contains now in
		// its pre-midnight portion closes tomorrow.
		if start > end && nowMins >= start {
			endT = endT.AddDate(0, 0, 1)
		}
		if !endT.After(now) {
			continue
		}
		if !found || endT.After(best) {
			best, found = endT, true
		}
	}
	return best, found
}

func (r RoE) validate() error {
	if _, err := r.MaxRiskLevel(); err != nil {
		return fmt.Errorf("rules_of_engagement.max_risk: %w", err)
	}
	// Categories must name members of the closed taxonomy so a typo fails CLOSED
	// at load instead of silently never-matching a forbidden-list entry.
	for _, c := range r.AllowedCategories {
		if _, err := action.ParseCategory(c); err != nil {
			return fmt.Errorf("rules_of_engagement.allowed_categories: %w", err)
		}
	}
	for _, c := range r.ForbiddenCategories {
		if _, err := action.ParseCategory(c); err != nil {
			return fmt.Errorf("rules_of_engagement.forbidden_categories: %w", err)
		}
	}
	// A testing window is a rules-of-engagement control, so a bound that is not
	// exactly HH:MM is a load error naming the offending value — not a silently
	// different time. See parseHM.
	for i, w := range r.TimeWindows {
		if _, err := parseHM(w.Start); err != nil {
			return fmt.Errorf("rules_of_engagement.time_windows[%d].start: %w", i, err)
		}
		if _, err := parseHM(w.End); err != nil {
			return fmt.Errorf("rules_of_engagement.time_windows[%d].end: %w", i, err)
		}
	}
	// Pacing knobs must be sane so a typo can't silently disable throttling.
	if math.IsNaN(r.MaxRPS) || math.IsInf(r.MaxRPS, 0) || r.MaxRPS < 0 {
		return fmt.Errorf("rules_of_engagement.max_requests_per_second must be a non-negative number")
	}
	if r.MaxConcurrent < 0 {
		return fmt.Errorf("rules_of_engagement.max_concurrent_actions must be >= 0")
	}
	// Policy lists fail CLOSED at load: an entry missing its tool, provenance or
	// with an unparseable ceiling is a load error, never a silently-ignored row.
	for _, e := range r.AlwaysAllow {
		if err := e.validate("rules_of_engagement.always_allow", true); err != nil {
			return err
		}
	}
	for _, e := range r.HardDeny {
		if err := e.validate("rules_of_engagement.hard_deny", false); err != nil {
			return err
		}
	}
	return nil
}
